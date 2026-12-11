# ML-DSA Security Audit Checklist

## Cryptographic Correctness

- [ ] All NIST FIPS 204 test vectors pass (keygen, siggen, sigver)
- [ ] ACVP test vectors pass for all parameter sets
- [ ] SIMD and portable implementations produce identical outputs
- [ ] Deterministic: same seed always produces same output
- [ ] Rejection sampling correctly implements FIPS 204 bounds
- [ ] Message representative derivation matches FIPS 204 Algorithm 2
- [ ] Signature encoding/decoding is bijective

## Entropy and Randomness

- [ ] All entropy sources properly validated
- [ ] RNG integration uses lib-q-random correctly
- [ ] No direct SHAKE usage bypassing RNG in hardened mode
- [ ] Entropy quality tests pass (non-duplicate, distribution)
- [ ] NIST DRBG mode works for KAT compatibility

## Side-Channel Resistance (Hardened Mode)

- [ ] Sensitive data zeroized after use (when zeroize feature enabled)
- [ ] Constant-time operations where possible (in `hardened` mode)
- [ ] No timing variations based on secret values
- [ ] No branching on secret data in critical paths

## Fault Injection

**Not covered by the checklist above, and until this review (2026-09-05) nothing in this
crate's docs named fault injection as a threat at all.** The Side-Channel Resistance checklist
above only asks about timing/branching; there is no "Fault Injection" heading anywhere under
`lib-q-ml-dsa/docs/` or in `MODES.md` before this entry.

Two published attacks recover an ML-DSA/Dilithium secret key by fault injection during
**randomized (hedged) signing** — the mode FIPS 204 and this crate select by default (`random`
feature; see [MODES.md](MODES.md)), chosen specifically because randomized signing was believed to
blunt the deterministic-mode attacks:

- Krahmer, Pessl, Land, Güneysu, *"Correction Fault Attacks on Randomized CRYSTALS-Dilithium"*,
  IACR TCHES 2024(4) (ePrint 2024/138): a "skipping fault correction" attack that faults the key
  addition combining the secret masking polynomial with the random nonce, then corrects the faulty
  signature to recover a secret intermediate. Demonstrated on real hardware (clock glitches on an
  ARM Cortex-M4); 512–1024 faulty signatures suffice for Dilithium2 (≈ ML-DSA-44).
- Ouyang, Wang, Liu, Wu, Wang, Fan, *"Improving Skipping Fault Correction Attacks on Randomized
  Dilithium via MILP"*, ePrint 2026/1448: proves Krahmer et al.'s full-rank
  collection strategy is unnecessary, derives a minimum fault count `M_min` from an MILP model, and
  needs **fewer faults** than Krahmer et al. at every NIST level. Plain-setting reductions: 25.9%
  (L2/ML-DSA-44), 16.2% (L3/ML-DSA-65), 25.6% (L5/ML-DSA-87). **Shuffling-setting** reductions:
  25.6% (L2), 13.5% (L3), 26.3% (L5).

**The "shuffling setting" both papers attack is the same countermeasure class this crate's
`hardened` feature ships as `ntt_at_layer_0_shuffled` / `invert_ntt_at_layer_0_shuffled`
(`src/simd/portable/ntt.rs`, `src/simd/portable/invntt.rs`) — a Fisher-Yates-permuted execution
order for NTT layer 0.** That code's own doc comment scopes its purpose correctly ("mitigating
order-dependent side channels") and never claims fault resistance, so nothing here is
misadvertised (contrast the pre-2026-08-15 `fault_injection_protection` flags in `lib-q-aead` /
`lib-q-hpke`, corrected in `docs/crypto-signoff-register.md`'s fault cross-cutting section). But
neither paper's finding was reachable from this crate's docs before now: both model "shuffling" as
an attacked countermeasure and show it *raises the fault count an attacker needs by 13.5–26.3%, not
that it defeats key recovery*. A reader of `MODES.md`'s "Hardened Mode ... high-security
deployments" framing had no way to learn that shuffled NTT-layer-0 order is not a fault-injection
countermeasure.

**OBSERVED, `src/ml_dsa_generic.rs`: the exact key-addition step both attacks fault has no
self-check, and `sign_internal` never re-verifies its own output before releasing it.** The
"key addition combining the secret masking polynomial with the random nonce" that Krahmer et
al. and this paper's fault model target is `add_vectors::<SIMDUnit>(COLUMNS_IN_A, &mut mask,
&challenge_times_s1[...])` — `src/ml_dsa_generic.rs:342` (plain path) / `:416` (`hardened`
path, after the masked-share merge), repeated at `:1184`/`:1258` and `:2071`/`:2145` for the
other two parameter-set instantiations (ML-DSA-44/65/87, i.e. L2/L3/L5 — identical pattern all
three times). `sign_internal` serializes `mask` into the signature and returns `Ok(())`
immediately after (`:522`–`:547`) with no recomputation or comparison of its own output; the
only place in this file that recomputes a commitment hash to check a signature is
`verify_internal` (`:641`–`:664`), which runs on the *receiving* side, not the signer's. So a
fault that corrupts this addition (skips it, flips it, or otherwise perturbs it) without
pushing `mask`/`w0` outside the rejection-sampling bounds checked at `:346`/`:349`/`:361`
(exactly the fault class both papers assume, since a caught fault just triggers rejection
resampling, not key exposure) is signed and returned with zero further validation. This
confirms, rather than merely suspects, the gap: no redundant recomputation, no error
detection on the masked-nonce combination both attacks fault, no infective countermeasure.
`lib-q-ml-dsa` does not even carry an advisory `fault_injection_protection` flag like
`lib-q-aead`/`lib-q-hpke` do.

**MLDSA-F-1 — is a software correction-fault countermeasure worth adding, or is this out of the
library's stated threat model?** Both attacks require physical fault-injection access
(clock/voltage glitching, EM/laser fault injection), which `docs/security.md`'s adversary list
(quantum, unlimited classical compute, timing/power/cache side-channel, memory-safety) does not
name. Whether `lib-q-ml-dsa` should add a detection/redundancy countermeasure — and which class, since
both attacks target the mode NIST selected specifically to blunt physical attacks — is a human
call. Recorded here as an open question, not as a fix in progress: neither paper proposes a
countermeasure to implement. Indexed in `docs/crypto-signoff-register.md`'s fault cross-cutting
section as **MLDSA-F-1**.

### Deterministic signing: one faulted signature (challenge sampling), reviewed 2026-12-01

The two attacks above target hedged signing and need hundreds of faulty signatures. A third paper
targets **deterministic** signing and needs **one**:

- Shin, Jeon, Bae, Park, Kim, *"Public Coefficient Matters: A Practical Differential Fault Attack
  on ML-DSA and HAETAE"*, ePrint 2026/1344. Per its abstract: a fault in the **challenge sampling
  procedure** of deterministic ML-DSA, after which a single faulted signature is enough to recover
  the secret key needed to forge. The attacker does not need to see the faulted challenge, and
  tells an intended fault from an unintended one using public data only. Evaluated in simulation
  and by practical fault injection (clock glitching). A countermeasure is proposed. The HAETAE half
  has no counterpart here: this workspace ships no HAETAE.

Only the abstract was re-read for this entry; the full text could not be fetched on the review
date. Two details below come from a reading of the full text on 2026-08-18 and were not re-checked:
the fault makes the sampling loop exit early, so the challenge has fewer than τ non-zero
coefficients, and the proposed countermeasure is to check, inside the rejection loop, that the
challenge has exactly τ of them.

**Where it lands in this crate.** Challenge sampling is `sample_challenge_ring_element`
(`src/sample.rs:508`). Its loop is `inside_out_shuffle` (`:478`), whose only exit condition is
`done = *out_index == result.len()` (`:498`). `sign_internal` calls it at
`src/ml_dsa_generic.rs:323` (and at `:1165` and `:2052` for the other two parameter sets) and hands
the result straight to `ntt` (`:328`) and to the multiplication by `s1` (`:339`). **Nothing between
sampling and use counts the non-zero coefficients**: `grep -niE 'hamming|weight' src/sample.rs`
finds nothing. In a fault-free run that count is always τ, because the loop cannot end before the
last placement, so the missing check is not a functional defect. It is the paper's countermeasure,
and it is not implemented.

**Which callers are exposed.** The attack pairs a genuine and a faulted signature that share the
same mask `y`, which means the same key, message and `rnd`. The `randomness` argument decides that:

- Every native signing function of this crate (`ml_dsa_{44,65,87}::sign*`) takes
  `randomness: [u8; SIGNING_RANDOMNESS_SIZE]` from the caller. A caller that passes a constant is
  in the paper's setting; FIPS 204 deterministic signing is `rnd = 0^32`.
  `examples/ml_dsa_no_std_example.rs` and `examples/ml_dsa_working_no_std.rs` pass all-zero bytes,
  under a "demonstration only" warning.
- The wrappers that choose for the caller draw fresh bytes for every signature: the WASM `sign`
  (`src/wasm.rs:113`) and `lib-q-sig`'s `Signature::sign` and `sign_with_context`
  (`lib-q-sig/src/ml_dsa.rs:618`, `:438`). Only `sign_with_randomness` and
  `sign_with_randomness_and_context` there take the caller's bytes.

**OBSERVED in a software model (2026-12-01; a scratch change, not kept in the tree).**
`inside_out_shuffle` was made to stop after `k` of the τ placements. Genuine and faulted signatures
of the same message under the same key went to a separate script that sees only the two signatures:
it recomputes the full challenge from `c̃`, tries every `k`, and keeps the `k` for which
`(z − z′)/(c − c′ₖ)` has all coefficients in `[−η, η]`. With `randomness` fixed to all-zero, over 60
pairs (3 parameter sets × 4 messages × `k ∈ {τ−1, τ−2, ⌊τ/2⌋, 1, 0}`, portable backend):

- `sign` returned `Ok` for all 60 faulted runs. No existing check notices the short challenge.
- This crate's own `verify` **rejected all 60 faulted signatures**. A signer that verified its
  output before releasing it would have withheld every one.
- The script recovered `s1` exactly in 50 of the 60, with exactly one surviving `k` each time. In
  the other 10 the two runs accepted on different rejection-loop iterations (the model faults every
  iteration; a real glitch targets one). The attacker sees that as a different `c̃` and discards
  the pair.
- With different `randomness` in the two runs (60 more pairs), `c̃` differed in all 60 and nothing
  was recovered.
- Built with `hardened`, the same 120 pairs gave the same counts. The masking in `src/hardened.rs`
  ("Side-channel hardening helpers") leaves the emitted signature unchanged and has no redundancy
  or recomputation check.

So the attack applies to this code under deterministic signing, and fresh randomness per signature
removes the pairing it depends on. The model does **not** show that a physical glitch can produce
this early exit on an optimised build of this crate; nothing here ran on hardware. It says nothing
about `s2`, `t0` or any other fault. Hedged signing is not a fault countermeasure in general: the
two papers at the top of this section attack it.

**Posture.** No fault countermeasure covers this path, as in the rest of the workspace
(`docs/crypto-signoff-register.md`, fault cross-cutting section: "Nothing in this repo implements a
fault countermeasure"). Physical fault injection is outside the adversary list in
`docs/security.md`, so this entry adds no obligation beyond **MLDSA-F-1**. It does change one
premise of that question: MLDSA-F-1 says neither randomized-mode paper proposes a countermeasure,
and this paper does. Two checks would stop this specific fault. The τ-count on the challenge works
by construction: after `k` placements the challenge has `k` non-zero coefficients. It costs a pass
over 256 coefficients per signing attempt. Verify-before-release is the one observed above; it
costs one extra verification per signature and is not specific to this fault. Whether to add either
stays the human call recorded as MLDSA-F-1. Until then, an integrator whose signing device can be
glitched should not pass constant `randomness`.

Verdict (one of OUT-OF-MODEL, GAP, INFORMATIONAL), for this paper against this crate:

Verdict: OUT-OF-MODEL

## Memory Safety

- [ ] No unsafe code with undefined behavior
- [ ] All array accesses bounds-checked
- [ ] No use-after-free or double-free issues
- [ ] Proper handling of uninitialized memory

## API Security

- [ ] Public API prevents misuse
- [ ] Clear separation between signing and verification keys
- [ ] Signature verification rejects invalid signatures
- [ ] No key recovery from signatures

## Implementation Quality

- [ ] All lints pass (cargo clippy)
- [ ] No compiler warnings
- [ ] Code coverage >80% for critical paths
- [ ] Documentation complete and accurate

## External Validation Requirements

### Timing Analysis
- [ ] Use Dudect or similar for constant-time validation
- [ ] Verify no timing variations based on secret values
- [ ] Test on multiple platforms and architectures

### Side-Channel Testing
- [ ] Power analysis on target hardware
- [ ] Electromagnetic emanation testing
- [ ] Cache timing analysis

### Fuzzing
- [ ] AFL++ or libFuzzer on parsing and signature verification
- [ ] Test with malformed inputs
- [ ] Test with edge case values

### Code Review
- [ ] External cryptographic expert review
- [ ] Security-focused code review
- [ ] Architecture review

### NIST Submission
- [ ] Submit for ACVP validation if seeking certification
- [ ] Pass all NIST test vectors
- [ ] Meet FIPS 204 compliance requirements

## Release Readiness Criteria

Before declaring implementation-complete:

1. All 30+ test suites passing (SIGGEN, mode tests, determinism, NIST comparison)
2. NIST FIPS 204 KAT vectors pass for all parameter sets
3. SIMD-portable byte-for-byte equivalence verified
4. Security audit checklist 100% complete
5. Documentation reviewed and published
6. CI pipeline passing on all platforms
7. External code review completed
8. No high-severity issues in cargo audit

## Automated Checks

The following automated checks are available:

```bash
# Run security audit script
./scripts/security_audit.sh

# Run specific security tests
cargo test --package lib-q-ml-dsa --features "hardened,zeroize" --test hardened_mode_tests

# Run compliance tests
cargo test --package lib-q-ml-dsa --features "fips-mode,acvp" --test fips_mode_tests

# Run determinism tests
cargo test --package lib-q-ml-dsa --features "simd256,random,acvp" --test determinism

# Run NIST KAT tests (vectors under `tests/kats/`)
cargo test --package lib-q-ml-dsa --features "mldsa44,mldsa65,mldsa87,std" --test nistkats
```
