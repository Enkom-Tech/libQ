# Zero-Knowledge Proofs Implementation

## Overview

Integration strategy for zero-knowledge proofs (ZKPs) into lib-Q, focusing on zk-STARKs for post-quantum security and scalability.

## Library layout and implementation status

This section is the single source of truth for where ZKP/STARK/Plonky functionality lives and when to use which stack.

- **lib-q-stark** (and `lib-q-stark-*` workspace crates): Core NIST-adapted STARK stack (SHAKE256 challenger, base field `Complex<Mersenne31>`, FRI, Merkle). Provides the minimal univariate STARK used by the default high-level API. The workspace lists the full set in the root [`Cargo.toml`](../Cargo.toml) (`lib-q-stark-air`, `lib-q-stark-field`, `lib-q-stark-fri`, `lib-q-stark-merkle`, `lib-q-stark-shake256`, and related crates).

- **lib-q-zkp**: The statement provers (unlinkable membership, credentials, `anon`) over `lib-q-stark` with a hiding PCS, plus the transparent `StarkProver` / `StarkVerifier` / `default_config` core, which is **not** zero-knowledge (crate default features include `zkp`).

- **lib-q-plonky**: Full Plonky3-derived STARK ecosystem. It is the complete port of the Plonky3 feature set: univariate STARK (lib-q-plonky-uni-stark), batch STARK (lib-q-plonky-batch-stark), Keccak AIR (lib-q-plonky-keccak-air), lookup arguments (lib-q-plonky-lookup), multilinear utilities (lib-q-plonky-multilinear-util). All of these are fully implemented; they are optional only in the sense of feature flags (e.g. `lib-q-plonky` with feature `full`). Use lib-q-plonky when you need batch proving, Keccak AIR, or lookup; use lib-q-zkp with lib-q-stark for the default high-level API.

- **Security**: The STARK / Plonky paths use NIST-approved primitives (SHAKE256) for the challenger and Merkle hashing in the default pipeline. The statement AIRs hash with **Poseidon-256** / **Poseidon2** in-circuit, which are not NIST-standardized and whose round counts over these fields are unreviewed.

## Unlinkable set-membership proof — RED / research (NOT signed off)

> **RED — experimental research, pending human cryptographer sign-off.** Everything in this
> section is gated behind the **membership freeze review**. The construction is **not peer-reviewed** —
> an IACR ePrint submission was desk-rejected, and it is now self-published as a preprint with an
> open-source reproduction artifact. It is **NOT proven sound, NOT audited, NOT
> production-ready**, and carries residual implementation risk. Do not deploy it as a
> security boundary until a human cryptographer signs off.

`lib-q-zkp` gained an **unlinkable set-membership** proof under the Fiat–Shamir domain
**`libq.zkfri.membership.v0`** (`lib-q-zkp/src/membership.rs`). It proves a Semaphore/Tornado-style
statement over a Poseidon-256 wide-digest Merkle tree:

```text
∃ (secret trapdoor t, path):  MerkleVerify(root, L = H(t), path)  ∧  N = H(domain ‖ t ‖ ctx)
reveal only (root, ctx, N);  the leaf L and the trapdoor t stay private.
```

A single secret trapdoor `t` produces both the Merkle leaf and a context-scoped nullifier `N`, so a
member proves admission while the verifier learns only an **unlinkable** nullifier (double-use under
one `ctx` collides on `N`). The wire format is frozen as **v0**
(`lib-q-zkp/docs/membership-wire-v0-FROZEN.md`). It ships in two arms; **both are RED / not signed
off**:

- **Arm A** — value field `Complex<Mersenne31>` = GF(p²); the **FRI challenge field is the degree-3
  extension GF(p⁶)** (~186 bits). It reaches **128-bit post-quantum security at the PCS / commitment
  layer**, where soundness is **binding on the SHAKE256 Merkle commitment** (128-bit). **Caveat:**
  the Poseidon-over-GF(p²) round-count soundness (the in-circuit wide-hash, obligation **O1**) is
  **STILL UNVERIFIED** — Arm A is therefore **not** a complete soundness proof, only a binding
  argument at the commitment layer. (`lib-q-zkp/src/air/unlinkable_membership.rs`,
  `lib-q-zkp/src/air/wide_hash.rs`.)

- **Arm B** — BabyBear base field (`p = 2³¹ − 2²⁷ + 1`, via `lib-q-stark-baby-bear`) with
  **Poseidon2** and a **octic `F_{p⁸}` challenge field** (≈247 bits). It reaches **128-bit
  post-quantum security at the PCS / commitment layer** (binding on the SHAKE256 Merkle commitment;
  conjectured and provable-Johnson query bounds both clear 128) — upgraded from the original degree-4
  config that capped at ~116-bit conjectured / ~99-bit provable. **Caveat:** the Poseidon2 round-count
  soundness (obligations **O1/O4**) is **STILL UNVERIFIED** — Arm B is therefore **not** a complete
  soundness proof, only a binding argument at the commitment layer.
  (`lib-q-zkp/src/air/unlinkable_membership_baby_bear.rs`; see `lib-q-zkp/docs/membership-arm-b-*` and
  `membership-arm-b-soundness-params.md` for the build spec, obligation packet, and computed bits.)

### Supporting crates (also RED / pending human sign-off)

- **lib-q-stark-baby-bear** — the BabyBear prime field `F_p` (`p = 2³¹ − 2²⁷ + 1`) implemented as a
  `lib-q-stark-monty31` instance; the base field for the Arm B membership STARK. (crates.io-only; no
  npm / wasm package.)

- **lib-q-transcript** — the shared **CFRG sigma / Fiat–Shamir duplex-transcript** discipline for
  lib-Q ZK proofs, in two instantiations: **K12** (out-of-circuit) and **Poseidon-256**
  (in-circuit). `no_std` + `alloc` capable (bare-metal builds with
  `--no-default-features --features alloc[,poseidon]`). Use it for **new** proving code; do **not**
  retrofit it into the frozen membership wire. **STATUS: RED, pending human sign-off
  on the construction + labels.** (crates.io-only; no npm / wasm package.)

## Strategic Alignment

- **Post-quantum security**: zk-STARKs use collision-resistant hash functions
- **Privacy enhancement**: Enables privacy-preserving applications
- **Scalability**: Proof size grows logarithmically with computation complexity
- **Transparency**: No trusted setup required

## Use Cases

1. **Unlinkable set membership**: admit a member, and detect double use, without learning which member
2. **Anonymous credentials, proof of personhood, rate-limited tokens** (`lib-q-zkp`, feature `anon`)
3. **Computational integrity** over your own AIRs (transparent core: nothing in the trace is secret)

## Architecture

The public ZKP surface is **`lib-q-zkp`** (`lib-q-zkp/src/`: `lib.rs`, `membership/`, `stark_baby_bear.rs`, `anon/`, `air/`, and supporting modules). It builds on the in-repo STARK crates (`lib-q-stark*`, and optionally `lib-q-plonky*`) described in [Library layout and implementation status](#library-layout-and-implementation-status). There is **no** repository-root `src/zkp/` tree.

```
lib-Q workspace (ZKP-related)
├── lib-q-zkp/src/        # Statement provers, their AIRs, the transparent STARK wrapper
├── lib-q-stark*/         # Core STARK / FRI / Merkle / field stack
└── lib-q-plonky*/        # Plonky3-derived STARK ecosystem (feature-gated)
```

**External prover libraries** (Winterfell, `zkp-stark`, and similar) are **not** used as dependencies. Stack choice is expressed with Cargo features on workspace crates, not optional third-party ZKP engines.

## Historical implementation plan (obsolete)

An older phased checklist lived in this file and implied most work was unfinished. **That checklist was removed:** STARK prove/verify, FRI/Merkle infrastructure, WASM `cargo check`, benchmarks, and scheduled fuzzing are already present (see [Testing Strategy](#testing-strategy) and [ROADMAP.md](../ROADMAP.md)). Use those sections—not removed `[ ]` items—for status.

## Performance targets

The numbers below are **aspirational engineering goals**, not CI-enforced SLOs. Profile on your target CPU, trace size, and feature set.

### Proof Generation
- **Small proofs** (< 1KB): < 100ms
- **Medium proofs** (1-10KB): < 1s
- **Large proofs** (10-100KB): < 10s
- **Very large proofs** (> 100KB): < 60s

### Proof Verification
- **Small proofs**: < 10ms
- **Medium proofs**: < 100ms
- **Large proofs**: < 1s
- **Very large proofs**: < 10s

### Memory Usage
- **Proof generation**: < 1GB for typical use cases
- **Proof verification**: < 100MB for typical use cases
- **WASM compatibility**: < 50MB total memory usage

## Security Considerations

### Post-Quantum Security
- **Hash functions**: Multiple NIST-approved hash options are wired into the STARK stack (FIPS 202 family), including **SHAKE128**, **SHAKE256**, and **SHA3-256** where those backends are selected for challengers or Merkle layers.
- **Modular architecture**: Challengers and Merkle code paths can be instantiated over approved hash abstractions (`CryptographicHasher` and related traits in the `lib-q-stark-*` crates), so NIST hashes can be chosen per configuration.
- **Default recommendation**: **SHAKE256** is the challenger / Merkle choice of every STARK configuration in `lib-q-zkp`.
- **Field choice (STARK)**: The default native field for traces is **`Complex<Mersenne31>`** (`ZkpField` in `lib-q-zkp`), i.e. an extension of a small Mersenne prime field chosen for FFT and FRI efficiency. Soundness against a classical or quantum collision finder is driven primarily by **FRI parameters**, **query repetition**, and the **transcript hash** (SHAKE256 in the default stack), not by embedding the witness in a ≥256-bit prime field.
- **Proof parameters**: Tune blowup, number of queries, and grinding bits to your deployment’s security target; see `lib-q-stark` / `lib-q-zkp` tests for concrete configurations.

### Implementation Security
- **Constant-time operations**: All ZKP operations must be constant-time
- **Memory safety**: Secure memory management for sensitive data
- **Input validation**: Comprehensive validation of all inputs
- **Side-channel resistance**: Prevent timing and power analysis attacks

## Public API surface

Statement provers in [`lib-q-zkp`](../lib-q-zkp/) (all use the hiding PCS): `membership::prove_unlinkable_membership_zk`, `stark_baby_bear::prove_membership_bb_zk`, `air::narrow_credential_baby_bear::prove_credential_bb_zk`, and the `anon` module (feature `anon`). The transparent core is **`StarkProver`** / **`StarkVerifier`** with **`default_config`** (`lib-q-zkp/src/stark.rs`); it is **not** zero-knowledge and its ~62-bit challenge field is not a 128-bit configuration. Consumers of the umbrella crate enable **`zkp`** on **`lib-q`** and use the `libq::zkp` re-exports documented in [`lib-q/src/lib.rs`](../lib-q/src/lib.rs).

For authoritative signatures, run `cargo doc -p lib-q-zkp --all-features --open` locally, or see [docs.rs/crate/lib-q-zkp](https://docs.rs/crate/lib-q-zkp) when a release is published.

## Testing Strategy

This section tracks **what is automated in the repo and CI** versus **partial coverage** or **deferred** work. Primary test locations: [`lib-q-zkp/tests/`](../lib-q-zkp/tests/), [`lib-q-stark/tests/`](../lib-q-stark/tests/), and the fuzz harness under [`lib-q-zkp/fuzz/`](../lib-q-zkp/fuzz/).

### Unit Testing

| Item | Status | Where |
|------|--------|--------|
| Individual component testing | **Implemented** | STARK stack: [lib-q-stark/tests/](../lib-q-stark/tests/) (see [lib-q-stark/tests/README.md](../lib-q-stark/tests/README.md)). ZKP crate: unit tests next to the AIRs and provers, and [lib-q-zkp/tests/](../lib-q-zkp/tests/). |
| Proof generation / verification testing | **Implemented** | [unlinkable_membership_tests.rs](../lib-q-zkp/tests/unlinkable_membership_tests.rs), [zero_knowledge_tests.rs](../lib-q-zkp/tests/zero_knowledge_tests.rs), unit tests in `lib-q-zkp/src/`. |
| Error handling testing | **Partial** | Not every public error variant has a dedicated test. |
| DoS limits | **Partial** | STARK-layer: [lib-q-stark/tests/dos_protection_tests.rs](../lib-q-stark/tests/dos_protection_tests.rs); envelope length and depth bounds in the membership tests. |

### Integration Testing

| Item | Status | Where |
|------|--------|--------|
| WASM compatibility testing | **Not run** | `lib-q-zkp` has no WASM bindings; the umbrella `lib-q` WASM jobs compile the STARK stack. |
| Cross-platform testing | **Partial** | Linux CI matrix includes `zkp` (`lib-q`, `lib-q-zkp`). **Cross-Platform Builds** job compiles `lib-q` with `all-algorithms` (includes `zkp`) on multiple OSes; ZKP tests are not executed on every platform in CI. |
| Performance regression testing | **Not automated** | No Criterion benches for `lib-q-zkp`; `lib-q-phone-bench` measures the membership and credential proofs. |

### Security Testing

| Item | Status | Notes |
|------|--------|--------|
| Constant-time verification | **Partial (workspace)** | ZKP verifier paths are written with constant-time intent (see module docs in `lib-q-zkp/src/air/*`). CI **Constant-Time Verification** job targets `lib-q-sha3` / `lib-q-k12`, not ZKP-specific statistical timing gates. |
| Side-channel analysis | **Deferred** | No automated lab harness; design/review only. |
| Fuzzing of proof verification | **Implemented** | `cargo fuzz run zkp_verify_bytes` in [lib-q-zkp/fuzz/](../lib-q-zkp/fuzz/) (both byte-only membership verifiers). |
| Formal verification of critical components | **Deferred** | Not wired for the ZKP pipeline in this repository. |

Scheduled fuzzing: [.github/workflows/zkp-fuzz-scheduled.yml](../.github/workflows/zkp-fuzz-scheduled.yml) (weekly `workflow_dispatch` / cron).

## Future Enhancements

### Advanced ZKP Types

The current ZKP stack is zk-STARK based (SHAKE256 / SHA-3 family), which is inherently post-quantum secure. Classical ZKP systems that rely on elliptic-curve pairings or discrete-logarithm hardness (e.g. zk-SNARKs, Bulletproofs, Plonk, Halo2) are **not in scope** for this library — they depend on classical asymmetric assumptions and are broken by quantum adversaries.

Planned post-quantum-safe enhancements:
- [ ] Recursive STARK composition (none ships: the earlier recursive verifier AIRs did not check the inner statement and were removed)
- [ ] Heavier batch proof accumulation APIs (FRI-based batching where not yet exposed)
- [ ] Post-quantum range proofs built on STARK arithmetic circuits

### Performance Optimizations
- [ ] GPU acceleration for proof generation
- [ ] Parallel verification algorithms
- [ ] Proof compression techniques
- [ ] Memory-efficient algorithms

### Application-Specific Circuits
- [ ] Blockchain transaction circuits
- [ ] Machine learning inference circuits
- [ ] Database query circuits
- [ ] Financial calculation circuits

## Success Metrics

### Technical Metrics
- [ ] Proof generation time < target benchmarks
- [ ] Proof verification time < target benchmarks
- [ ] Memory usage < target limits
- [ ] WASM compatibility verified
- [ ] Zero security vulnerabilities
