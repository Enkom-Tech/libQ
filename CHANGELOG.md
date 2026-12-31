# Changelog

All notable changes to this workspace are documented here. Versions follow the shared `[workspace.package]` version in the root `Cargo.toml`.

## Unreleased

### Fixed

- PR summary no longer says PASSED when the WASM or documentation job failed.
- PR comment no longer says "ready for review" when the WASM or documentation job failed.
- A failed public documentation build now fails the documentation check and shows the error.
- The documentation check no longer claims that all public APIs are documented.

## 0.1.0-rc.1

> **Upgrade priority: high.** Read the security advisories below: they cover `lib-q-mve`,
> `lib-q-zk-encryption-proof`, the provers removed from `lib-q-zkp` and earlier hiding membership
> proofs. 0.0.12 and earlier releases are affected. This release is breaking.

### Release

- **Lockstep version 0.1.0-rc.1** for every published crate and `@lib-q/*` npm package. This is the
  release candidate for 0.1.0: it carries breaking API and wire format changes, and under Cargo's
  pre-1.0 convention an incompatible change bumps the MINOR segment. 0.1.0 final follows the
  critical-algorithm audits.
- **First publication** of the crates `lib-q-pwhash` and `lib-q-aegis` and the npm package
  `@lib-q/ml-dsa`.

### Security — secret keys are wiped with default features

Wiping is best effort: small stack temporaries inside the arithmetic and values returned by value are not cleared. This holds for every wipe listed in this release.

- `lib-q-ml-dsa`: `zeroize` is now a default feature (before, a direct dependency wiped nothing). A signing key therefore implements `Drop`.
- `lib-q-mayo`: `zeroize` is now a default feature. Keys and signing buffers were already wiped (by a volatile-write fallback); the default now uses the `zeroize` crate for them and also wipes the SHA-3 states that absorb secret seeds (before, those states were not wiped).
- `lib-q-hqc`: secret keys, shared secrets, seeds, sampled vectors, multiplication and decoding buffers and HQC's own SHAKE256 sponge are cleared in every build, with or without `zeroize` (before, `HqcKemSecretKey`, `HqcPkeSecretKey` and `HqcKemSharedSecret` were never cleared). The opt-in AES DRBGs clear their key and counter.
- `lib-q-kem`: the `cb-kem` feature now enables `lib-q-cb-kem/zeroize` (before, Classic McEliece keys reached through `lib-q-kem` were not wiped).
- `lib-q-mac`: the SHA-3 states that absorb MAC keys are cleared on drop (before, they were not; `QcwMacKey` itself already was).
- `lib-q-blind-token`: the issuer trapdoor and the sampler state derived from it are cleared on drop (before, never).

### Security — secrets are not printed, and derivation states are wiped

- `Debug` no longer prints secrets: HQC secret keys, shared secrets and AES DRBG; ML-KEM decapsulation and decryption keys; SLH-DSA `SkSeed`/`SkPrf` (and so `SigningKey`); the Classic McEliece and `lib-q-random` DRBG states and KT128 expander; FN-DSA SHAKE states and PRNGs; `lib-q-ring` polynomials; DKG `ShareEvaluation`; `BlindOpening`; `lib-q-zkp` `CredentialWitness`.
- The `zeroize` feature of `lib-q-ml-dsa`, `lib-q-hqc` and `lib-q-mayo` now also wipes their SHA-3 states.
- `lib-q-kem`, `lib-q-dkg` and `lib-q-slh-dsa` gain a default `zeroize` feature that wipes their SHA-3 states; the threshold crates enable it for `lib-q-dkg`.
- `lib-q-sha3`: with `zeroize`, the four-way SHAKE and TurboSHAKE functions wipe their states and block buffer, and `lib-q-slh-dsa` wipes the input blocks it builds for them (before, SLH-DSA SHAKE signing left copies of the secret seed behind).
- `lib-q-fn-dsa`: `zeroize` is now a default feature and wipes the state of the seeded generator; `lib-q-random`'s `zeroize` clears the KT128 expander and `lib-q-k12` states.
- `lib-q-blind-token`: the secret temporaries of preimage sampling are cleared after each signature.
- `Debug` no longer prints secrets either for `lib-q-random`'s `UserEntropySource`, `lib-q-aead`'s `StackBuffer` (and so `KeyBuffer`), the ring elements of `lib-q-dkg` and `lib-q-blind-token` (`Rq`, `RqNtt`), `lib-q-zkp`'s `Issuer` and `lib-q-poseidon`'s sponge state.

### Security — wipes that did not happen

- Several `zeroize` features did not pass the request on to every crate that holds secrets (some of those crates were wiping anyway, only because another crate in the build enabled the feature). The `zeroize` features (or the dependency declarations) of `lib-q`, `lib-q-aead`, `lib-q-blind-pcs`, `lib-q-blind-token`, `lib-q-cb-kem`, `lib-q-dkg`, `lib-q-hash`, `lib-q-hpke`, `lib-q-hqc`, `lib-q-kem`, `lib-q-mac`, `lib-q-ml-dsa`, `lib-q-prf`, `lib-q-sig`, `lib-q-slh-dsa`, `lib-q-stark-fri`, `lib-q-stark-merkle`, `lib-q-threshold-kem-lattice`, `lib-q-threshold-raccoon` and `lib-q-zkp` now pass it on to the crates that hold the secrets. `lib-q-hash` now enables `zeroize` by default.
- `lib-q-ml-dsa`, `lib-q-dkg`, `lib-q-threshold-raccoon` and `lib-q-stark`: secret polynomials and field elements were overwritten with plain assignments, which the compiler may remove. The stores are now kept, and DKG and Raccoon also wipe their intermediate share, mask and opening buffers.
- `lib-q-ml-kem`: the temporaries of K-PKE encryption and decryption, and the unreduced product in key generation, are wiped.
- `lib-q-cb-kem`: with `zeroize`, the intermediate buffers of key generation, encapsulation and decapsulation are wiped, and so is the AES DRBG state on drop.
- `lib-q-hpke`, `lib-q-aead`: the wipe helpers use the `zeroize` crate. HPKE's `KmacRng` is wiped on drop, and HPKE's secret buffers that grow wipe their old allocation first.
- `lib-q-hash`, `lib-q-k12`: the input buffered by ParallelHash and KangarooTwelve is wiped (with `zeroize`).
- `lib-q-blind-token`, `lib-q-zkp`, `lib-q-dkg`, `lib-q-blind-pcs`: the witnesses, openings, credentials, issuance state and sampler buffers are cleared on drop.
- `lib-q-sss`: `split` no longer leaves a copy of each random coefficient on the stack.
- `lib-q-prf`, `lib-q-random`, `lib-q-kem`: expansion buffers, DRBG states and the wasm encapsulation result are wiped.
- `scripts/ci-guard-secret-wipes.sh` fails CI on a `ZeroizeOnDrop` marker without `Drop` and on a wipe written as a plain store.

### Fixed — ML-DSA-44 category and the `hpke` feature

- ML-DSA-44 is reported as NIST security category 2, the one FIPS 204 Table 1 claims (before, 1). `algorithms_by_security_level` lists it under 2, no longer under 1, and `SecurityLevel` gains `Level2`, which breaks exhaustive matches.
- The `hpke` feature of `lib-q` now re-exports `lib-q-hpke` as `libq::hpke` (before, it added the dependency and nothing was reachable).

### Security advisory — `lib-q-mve` removed

`lib-q-mve` is removed: its rekey proof did not bind the key commitment, epoch, recipients or KEM ciphertexts, and 0.0.10, 0.0.11 and 0.0.12 also let anyone holding an envelope for 64 or fewer recipients solve for the group key `K` (treat every such `K` as disclosed); those three versions were yanked on crates.io on 2026-12-22, and no published version of the crate is left unyanked.

### Security advisory — `lib-q-zk-encryption-proof` 0.0.11 and 0.0.12 disclose the message

Proofs made with crates.io `lib-q-zk-encryption-proof` 0.0.11 or 0.0.12 are **not zero-knowledge**,
also under a hiding config: the secret message `μ` sits in a table too short to be hidden. **Treat
every message and every shared secret behind such a proof as disclosed**, and treat proofs from the
yanked 0.0.9 and 0.0.10 the same way. The `lib-q-threshold-kem-lattice` documentation up to 0.0.12
told deployments that need closure A to call this crate's gate. There is no usable closure A: rely
on an authenticated encapsulator and a decapsulation budget (closures B and C). Versions 0.0.11 and 0.0.12 were
yanked on crates.io on 2026-12-22; no published version of the crate is left unyanked. The crate is no longer published, and `lib-q-plonky-batch-stark` now refuses the assembled proof under a hiding PCS.

### Fixed — hiding floor and seeded configs

- `lib-q-stark` enables `std` by default (before, it linked `std` through a dependency it no longer
  has). Set `default-features = false` for `no_std`.
- **Breaking:** `lib_q_stark::prove`, the `lib-q-plonky-uni-stark` provers and
  `lib-q-plonky-batch-stark`'s `prove_batch` (every instance) refuse, under a hiding PCS, traces too
  short to hide (`ProverError::TraceTooShortToHide`, a new variant in both `ProverError` enums);
  `Pcs` has a new required method `min_hiding_trace_height`.
- **Breaking:** `lib_q_zkp::stark::fast_proof_config` (2 queries, not sound) is no longer public.
- **Breaking:** the Mersenne31 hiding configs with caller seeds are gone (`zk_config`,
  `zk_config_with_seeds`, `zk_config_with_params`, `zk_config_with_seed_bytes`, `ZkConfig`), and
  `membership_zk_config_with_*` are crate-private. `membership_zk_config()` draws OS seeds.
- **Breaking:** `ZkProfileBb::measurement_only` needs the `unpriced-fri-sweeps` feature.
- Also from the earlier membership fix below: the phone profile's floor is 256 rows (not 128),
  `stark_baby_bear::MIN_ZK_DEPTH` went from 8 to 128, and `ProverError` gained
  `TraceTooShortToHide` and `NoEntropy`, which breaks exhaustive matches.

### Security advisory — forgeable and witness-revealing proofs removed from `lib-q-zkp`

An internal review of `lib-q-zkp` found provers that do not prove what their names say. None was
fixed; all are removed. **Do not rely on any proof made or accepted by them.** crates.io
`lib-q-zkp` 0.0.10, 0.0.11 and 0.0.12 contain them; the npm packages `@lib-q/zkp` and
`@lib-q/core` 0.0.10–0.0.12 export the preimage prover.

- **Forgeable: recovery-policy proofs (v0 and hybrid).** A proof that verifies can be built for any
  policy commitment without its keys; `freshness_epoch` and `crypto_suite_id` can be rewritten
  after proving, and the hybrid variant does not bind the commitment at all.
- **Forgeable: `ip` credential and identity proofs, `verify_membership` / `ip::auth`.** The
  credential AIR never reads its public values (any attribute can be claimed); a non-member built
  from public tree data passes the membership checks; the identity proof has no relation to ML-DSA.
- **Forgeable or vacuous: `TransactionAir`, `PoseidonHashAir`, `StateTransitionAir`,
  `RangeProofAir`, `ArithmeticAir`, and the recursive verifier / aggregation AIRs** (public values
  unbound, or the inner statement unchecked).
- **Reveals the secret: preimage proofs** (`prove_preimage`, `zkpProvePreimageJson`,
  `ZkpProver::prove_secret_value`). The proof opens the witness; treat every secret passed to it as
  disclosed.
- **Reveals the witness: the transparent membership and credential provers**
  (`prove_unlinkable_membership`, `prove_membership_bb`, `prove_credential_bb`,
  `prove_narrow_membership_bb`). Treat every `t` behind such a proof as disclosed.

**Removed (breaking):**

- `lib-q-zkp`: the `api`, `ip`, `circuit`, `aggregation` and `wasm` modules; the recovery-policy
  wire codecs; `ZkpProver`, `ZkpVerifier`, `create_zkp`, `available_algorithms`,
  `PoseidonMerkleTree`; all AIRs except those of the membership, credential and `anon` statements
  and their hash gadgets; `StarkVerifier::derive_challenges` / `derive_query_positions`; the
  transparent membership configs and `default_config_bb`; the `wasm`,
  `recursive-proofs-experimental` and `trace-debug` features; `ProofMetadata` variants other than
  `None` and `UnlinkableMembership`, and the latter's `zk` field.
- The membership envelopes (Arm A and Arm B) accept only the hiding flag (`flags = 0x01`).
- The npm package `@lib-q/zkp` is no longer built; `@lib-q/core` no longer exports proof functions.
- `lib-q-zkp`, transparent statement provers and verifiers: `prove_unlinkable_membership`,
  `prove_unlinkable_membership_with_config`, `verify_unlinkable_membership`,
  `verify_unlinkable_membership_with_config`, `prove_membership_bb`, `verify_membership_bb`,
  `verify_membership_bb_bytes`, `encode_membership_envelope_bb`, `prove_credential_bb`,
  `verify_credential_bb`, `prove_narrow_membership_bb`, `verify_narrow_membership_bb`.
- `lib-q-zkp`, configs and their types: `default_config_bb`, `BbConfig`, `BbPcs`, `BbValMmcs`,
  `BbChallengeMmcs`, `membership_config`, `membership_fast_config`, `MembershipConfig`,
  `MembershipPcs`, `MembershipChallengeMmcs`, `poseidon_config`, `poseidon_test_config`,
  `PoseidonConfig`, `PoseidonPcs`, `PoseidonChallengeMmcs`, `ZkPcs`, `ZkChallengeMmcs` and
  `FriQueryParams`.
- `lib-q-zkp`: the functions `prove_preimage_nist`, `verify_preimage_nist`,
  `prove_membership_with_config`, `verify_membership_with_config`,
  `verify_membership_with_depth_and_config` and `build_merkle_tree`, and the input types and
  constants of the removed AIRs (for example `CredentialSchema` and `KdfParams`).
- `lib-q-zkp::air`: `TraceGenerator`, `validate_trace_dimensions`, `poseidon_slice_to_field`,
  `merkle_root_to_bytes`, `merkle_root_from_bytes`, `shake256_commit`, `MAX_OPERATIONS`,
  `MAX_TRACE_WIDTH`, `MAX_TRACE_HEIGHT`, `PoseidonCommitmentRoot`, `PoseidonGadget::constrain` /
  `constrain_full_state` / `COLUMNS_PER_HASH`, `WideMerklePathBbAir` with `generate_path_trace_bb`,
  `path_public_values_bb`, `PATH_ROW_WIDTH` and `PATH_NUM_PUBLIC`; and the `AirError` variants
  `ExceedsMaxSize`, `InvalidInput`, `TraceMismatch`, `InvalidWitness`, `InternalError`,
  `NotSupported`, `MissingFriCommitPhaseOpenings` and `FriRoundCountMismatch`.
- `lib-q`: `libq::zkp` re-exports `StarkProver`, `StarkVerifier`, `default_config`, the proof types
  and `membership`; `ZkpProver`, `ZkpVerifier`, `MerklePath`, `prove_preimage`, `verify_preimage`,
  `prove_membership`, `verify_membership`, `verify_membership_with_depth`, `ArithmeticCircuit`,
  `CircuitAir`, `CircuitBuilder`, `IpCredential`, `compute_credential_commitment`,
  `prove_credential_attributes`, `verify_credential_proof` and the `zkp-recursive-experimental`
  feature are gone.
- `@lib-q/types`: the `ZkpPreimageProof` interface.
- Recursion-only hooks: `lib-q-stark`'s `initial_fri_eval_for_query` and
  `all_fri_reduced_openings_for_query`; `lib-q-stark-fri`'s `FriDataExtractor`,
  `SiblingValueRef`, `FriInitialEval`, `FriReducedOpenings` and the functions
  `verifier::initial_fri_eval_for_query` and `verifier::reduced_openings_for_query`;
  `lib-q-stark-merkle`'s `poseidon` feature (`PoseidonMmcs`, `PoseidonHasher`).

`StarkProver` / `StarkVerifier` with `default_config` remain. They are **not zero-knowledge**, and
their challenge field is about 62 bits.

### Fixed — membership proofs and field decoding

- **Privacy:** the hiding (ZK) membership proofs of `lib-q-zkp` leaked the holder secret `t` for
  short trees: the trace had fewer masking rows than the proof reveals evaluations. Arm A now pads
  to 128 rows, and `prove_membership_bb_zk` refuses a path shorter than that
  (`ProverError::TraceTooShortToHide`). Treat every `t` used in an earlier hiding proof as
  disclosed; earlier hiding proofs no longer verify.
- **Breaking:** `prove_unlinkable_membership_zk` takes only the witness and draws its own seeds
  (`prove_unlinkable_membership_zk_auto` is gone); the `*_zk_with_config` prover and verifier are
  no longer public.
- **Breaking:** no public function of the hiding BabyBear provers takes a mask seed.
  `prove_membership_bb_zk`, `verify_membership_bb_zk`, `prove_credential_bb_zk` and
  `verify_credential_bb_zk` take a `ZkProfileBb` (`DEFAULT` or `PHONE`) instead of a config, the
  provers draw fresh seeds from the OS, and the verifiers refuse proofs below the profile's hiding
  floor. `zk_config_bb`, `zk_config_bb_tuned`, `default_zk_config_bb` and `phone_zk_config_bb` are
  gone; `ZkProfileBb::prover_config` replaces them for other AIRs.
- **Breaking (proof bytes):** field elements now have exactly one serialized form.
  `MontyField31` (BabyBear, KoalaBear) refuses values `>= p`; `Mersenne31` refuses `>= p` and
  writes zero as 0 (it could previously write `p`). Proofs over Mersenne31 produced by earlier
  builds may no longer decode; regenerate them.
- `wire::proof_pack::unpack` no longer overflows on oversized lengths on 32-bit targets.

### Removed — `lib-q-lattice-zkp` and `lib-q-ring-sig`

`lib-q-lattice-zkp` and `lib-q-ring-sig` have been removed from the workspace. An independent audit
found **unsound parameters and missing zero-knowledge** in the lattice proof system (forgeable
Ajtai openings and private-membership proofs, an unsound batch verifier, and no zero-knowledge for
the presentation statements); `lib-q-ring-sig` was built entirely on those proofs. **Do not publish
either crate**. A sound redesign would be new,
separately reviewed work. crates.io 0.0.10–0.0.12 of both are yanked; the npm packages
`@lib-q/lattice-zkp` and `@lib-q/ring-sig` 0.0.10–0.0.12 are deprecated with the same notice.

- Removed both crates (including the LaZer-compat code, KAT vectors and fuzz harnesses), the
  `lib-q` `ring-sig` and `pilot-insecure-prf-transcript` features and their dev-dependencies and
  integration tests, the `lib-q-sca-test` `privacy` and `lattice-zkp-hardened` features and
  `privacy_workloads`, and the lattice workloads of `lib-q-phone-bench`.
- Removed `Algorithm::LatticeRingSignature`, `LatticeBlindIssuance`, `LatticeAnonymousToken`,
  `LatticeNullifierRegistry`, `LatticeWitnessNullifier` and `LatticeDualRingLb` from `lib-q-types`
  and the `lib-q-core` registry. Later `Algorithm` discriminants shift (serde/postcard indices and
  the wasm-bindgen numbers of `MixOnionRouting` and the variants after it); use the named variants,
  not numeric values.
- Removed their CI, coverage, publish, npm and KAT-manifest entries, the scheduled LaZer dudect
  workflow, and the higher-order-masking milestone note that scoped only the removed prover.
- `lib-q-ring` stays: `lib-q-ml-dsa` depends on it. `lib-q-sca-test` now enables `lib-q-ml-dsa/std`
  itself (the removed `lib-q-ring-sig` used to switch `lib-q-ring`'s `std` on in its graph).
- Both crates are listed in `scripts/withdrawn-crates.txt`, so the withdrawn-crates guard keeps
  them out of the tree.

### Security advisory — `lib-q-duplex-aead` withdrawn

`lib-q-duplex-aead` (TurboSHAKE duplex AEAD, `aead_id = 17`) has been removed from the workspace
and from `lib-q-aead`'s optional integrations. **The construction is forgeable:** associated data
and ciphertext are not domain-separated, so ciphertexts can be moved between AD contexts, and the
tag construction is unfinalized. No fix will be published; a corrected design would be a new,
separately reviewed AEAD.

- Removed the `lib-q-duplex-aead` crate, `lib-q-aead`'s `DuplexSpongeAead` wrapper and
  `duplex-sponge-aead` feature, `Algorithm::DuplexSpongeAead`, and `HpkeAead::DuplexSpongeAead`
  (plus HPKE feature wiring, benchmarks, KAT manifest entries, and CI/coverage lists).
- Every published crates.io version is yanked (`0.0.2`, `0.0.4`–`0.0.12`).

### Security advisory — `lib-q-hiae` and `lib-q-rocca-s` withdrawn

`lib-q-hiae` and `lib-q-rocca-s` have been removed from the workspace and from `lib-q-aead`
(the `rocca-s` feature, `RoccaSAead`, and `Algorithm::RoccaS`). **HiAE has a published key-recovery
attack** (ePrint 2025/1180). **Rocca-S is an unadopted IETF draft** (`draft-nakano-rocca-s`) with no
stable specification to conform to. No fix will be published.

- `lib-q-hiae` was never published to crates.io.
- `lib-q-rocca-s` `0.0.10`, `0.0.11`, and `0.0.12` are yanked on crates.io.

### Security

- **`lib-q-random` / `lib-q-cb-kem`: `ClassicalMcElieceRng` deterministic mode replaced; it was a
  64-bit LCG. BREAKING for seeded output.** `LibQCbKemProvider::generate_keypair` and
  `encapsulate` with `randomness: Some(seed)` expanded the caller's seed through
  `ClassicalMcElieceRng::new_deterministic_from_bytes` (re-exported as `lib_q_cb_kem::LibQRng`).
  That constructor folded the seed as `sum(byte << (i % 8))`, so a 64-byte seed selected one of at
  most 520201 streams, and the stream itself (Knuth LCG plus an invertible finalizer) was
  recoverable from its first 8 output bytes. Keys and ciphertexts derived from caller-supplied
  randomness through this path must be treated as compromised and regenerated. The deterministic
  mode is now a KT128 keyed counter-mode stream (domain `libQ-CB-KEM-DET-RNG-v1`) that absorbs the
  whole seed into a 256-bit key and never feeds output back into state. **The same seed now yields
  different keypairs and ciphertexts than in earlier releases.** `Debug` / `Display` for the type
  no longer print generator state. The `randomness: None` path (OS entropy) is unchanged.
  `ClassicalMcElieceRng::new_deterministic(u64)` and `randombytes_init` are now compiled out
  unless the new `lib-q-random` feature `kat-replay` (or `cfg(test)`) is on; a doc compile-fail
  test pins that production builds cannot reach them.

- **`lib-q-ml-kem`, `lib-q-hpke`, `lib-q-threshold-kem-lattice`: secret-dependent compares and
  selects go through `subtle` in every build.** No change to any output. ML-KEM decapsulation's
  re-encryption check and its K / K-bar select used a hand-written mask compare in the default
  build, which nothing stopped the compiler from turning into a branch; only `hardened` used
  `subtle`. Both builds now share one `subtle`-based module (`hardened` still adds its
  arithmetic-domain check). The HPKE constant-time helpers and the threshold-KEM re-encryption
  check moved to `subtle` as well. `scripts/ci-guard-ct-subtle.sh` keeps the hand-written shapes
  from returning.

- **Arm B membership STARK: challenge field moved to `GF(q^8)` so it clears 128 bits on the PROVEN
  (Johnson / BCIKS) bound.** `BbChallenge` is now `BinomialExtensionField<BabyBear, 8>`
  (≈247 bits; `BinomialExtensionData<8>` in `lib-q-stark-baby-bear`, constants self-certified by
  `tools/gen_octic_constants.py`). The previous `GF(q^5)` field cleared the conjectured bound only.
  `lib-q-stark-fri` already exposes `FriParameters::johnson_soundness_bits()`; the `lib-q-zkp`
  security-parameter gate now has an Arm B proven-bound test and a positive control. **Proof sizes
  and prover cost for Arm B increase** (larger challenge-field elements). Relabelling deployed
  OVERALL security from conjectured to Johnson still needs separate cryptographer sign-off.

- **`lib-q-ml-dsa` / `lib-q-ml-kem`: SHAKE sponge states and squeeze buffers keyed by secrets are
  now cleared when they go out of scope.** Key generation already zeroized `rho'`, `K`,
  `s1`, `s2` and `t0`, but the sponges that produced them were dropped as-is and still held the
  absorbed seed block, or a state from which `rho'` and `K` can be squeezed again. Reading that
  memory recovers the key-generation seed and therefore the signing key; this matters most when the
  seed is re-derived from a long-lived master secret. It is independent of `lib-q-sha3`'s
  `zeroize` feature, which never covered the internal states used by ML-DSA.

  - **ML-DSA (portable, AVX2, NEON):** the SHAKE sponge used by ML-DSA is now an in-crate
    `Sponge` (one `[u64; 25]`, no block buffer, not `Clone`) that clears its lanes in `Drop`; the
    AVX2 4-way state does the same, and the one-shot batched SHAKE256 no longer goes through
    `lib_q_sha3::parallel::shake256_x4`, whose four states and padded final blocks stayed on the
    stack. The `rho'` seed copies, squeezed blocks and sampled `s1`/`s2` coefficients in
    `sample_four_error_ring_elements`, and the `rho''` seed copies and mask bytes in
    `sample_mask_vector`/`sample_mask_ring_element`, are cleared, as is the `K`-keyed stream buffer
    of the `hardened` signing-key split. The 4-way squeeze API now fills a caller buffer instead of
    returning blocks by value, so no unreachable copies are made. Like every other wipe in this
    crate it is active with the `zeroize` feature (implied by `hardened`).
  - **ML-KEM:** `lib-q-ml-kem` now builds `lib-q-sha3` with `zeroize`. Measured before the change:
    dropping a `Shake256` hasher, a `Shake256Reader` or a `Sha3_512` left the absorbed 32-byte
    seed and the Keccak state in memory; after it, nothing survives. That covers `G(d || k)`, `H`,
    `J(z || c)`, the K-PKE key-generation and decapsulation `PRF` streams and the matrix `XOF`.
    `G` also clears its 64-byte output after splitting it, `PRF` returns a `Zeroizing` buffer,
    and `sigma` is held in a `SecretB32`.
  - No key, signature, ciphertext or KAT changes: NIST KAT, ACVP and Wycheproof suites pass
    unchanged, and the sponge is checked byte-for-byte against `lib-q-sha3` for every input/output
    alignment.
  - Tests: a test-only audit hook (`lib-q-ml-dsa/src/wipe.rs`) records every wipe and whether the
    memory was still populated before / after it. Key generation and signing are checked for
    ML-DSA-44/65/87 on the portable and AVX2 back-ends (the NEON tests are in the tree and run in
    the aarch64 QEMU job), with exact per-buffer counts for the two samplers.
    `lib-q-ml-kem/tests/hash_state_wipe.rs` drops each hasher in place and scans the freed slot.
    Each was confirmed to fail with the corresponding wipe removed.

### Added

- **`lib-q-pwhash` (new crate): TSMH-1**, a memory-hard password KDF with Argon2id's memory layout
  over TurboSHAKE256. It is not Argon2id and does not produce Argon2id outputs.
- **`lib-q-zkp`: `anon` module** (`libq.anon.v0`): hash-only anonymous credentials, proof of
  personhood, blind issuance and rate-limited tokens. **RED** until independently reviewed; see
  [`lib-q-zkp/docs/anon-cred-v1.md`](lib-q-zkp/docs/anon-cred-v1.md).
- **`lib-q-kem`: `combiner` module** (feature `combiner`): an ML-KEM-1024 + HQC-256 combined KEM.
- **`lib-q-saturnin`: `SaturninAead::encrypt_in_place_detached` and
  `decrypt_in_place_detached`**, with the same output as `encrypt` and `decrypt`.

### Removed

- **HiAE and Rocca-S** (`lib-q-hiae`, `lib-q-rocca-s`, `lib-q-aead`'s `rocca-s` feature and
  `RoccaSAead`, `lib-q-types::Algorithm::RoccaS`) are removed; see the security advisory above. Later `Algorithm` discriminants shift; use the named variants, not numeric values.
  Launch AEADs are Saturnin and AEGIS-256.

### Changed — BREAKING (API)

- **`lib-q-hqc`: the `debug_state()` methods and the features `debug-drbg-state` and `debug-drbg-state-defmt` are removed**; they printed DRBG keys. The `defmt` dependency and its feature go with them. `HqcKemSharedSecret`, `Shake256Xof`, `KatPrng` and the AES DRBGs now implement `Drop`.
- **`lib-q-core`: `KemKeypair`, `KemSecretKey`, `SigKeypair` and `SigSecretKey` no longer implement `serde::Serialize` / `Deserialize`.** To store a secret key, serialize `secret_key.data` yourself.
- **`lib-q-blind-token`: `Trapdoor::r` is private.**
- **Types that now wipe themselves implement `Drop`, so their fields can no longer be moved out:** `lib-q-blind-token`'s `IssueState` and `Credential`, `lib-q-dkg`'s `ShareEvaluation`, `lib-q-blind-pcs`'s `BlindOpening`, and `lib-q-zkp`'s `CredentialWitness`, `MembershipWitness` and anonymous `Credential`.

- **`lib-q-sig`: `MlDsa::generate_keypair_with_randomness([u8; 32])` is removed; use
  `MlDsa::generate_keypair_with_seed(&Zeroizing<[u8; 32]>)` instead.** The 0.0.12 entry below
  claimed `generate_keypair_with_randomness` "moves the seed into a `Zeroizing` buffer" — that
  overstated it: the parameter was still `[u8; 32]` (`Copy`), so `Zeroizing::new(randomness)`
  only protected its own internal copy and never cleared the caller's argument, which stayed live
  and unprotected on the stack for the rest of the call. `generate_keypair_with_seed` takes the
  seed by reference from a caller-owned `Zeroizing` buffer instead, so lib-q-sig never holds an
  ML-DSA key-generation seed by value. `MlDsa::generate_keypair` (std) and `generate_keypair_wasm`
  are also fixed: the RNG output and the derived seed array are now held in `Zeroizing` buffers
  end to end, instead of a plain `Vec<u8>` / `[u8; 32]` that was never cleared.

- **`lib-q-ml-dsa`: the `avx2`/`neon` submodules of `ml_dsa_{44,65,87}` now run the platform
  backend their name promises.** Previously `ml_dsa_{44,65,87}::{avx2,neon}::*` were generated by
  the exact same macro as `::portable::*`, with no type substitution: calling
  `ml_dsa_44::avx2::sign(...)` silently ran the portable implementation. The KAT, wycheproof and
  determinism tests and manual benches that exercise `::avx2`/`::neon` were therefore comparing
  portable against portable, not against real AVX2/NEON code. They now delegate to the real,
  already-implemented `crate::ml_dsa_generic::instantiations::{avx2,neon}` backends — the same
  ones `crate::ml_dsa_generic::multiplexing`'s runtime dispatch already used — keeping the same
  public API, with one exception: `ml_dsa_87::{avx2,neon}::sign_mut` now take the signing key as
  `&[u8; 4896]`, not `&MLDSA87SigningKey`. The `neon` submodule's `#[cfg]` is corrected from
  `feature = "simd128"` to `all(feature = "simd128", target_arch = "aarch64")`, matching where the
  NEON backend actually exists; it previously compiled (as a portable stub) on any
  `simd128`-enabled target, and code that named it on another target no longer compiles.

- **`lib-q-ml-kem` is a plain `rlib` and builds and tests `no_std` + `alloc`.** The crate no
  longer declares `crate-type = ["cdylib", ...]`, so `cargo test -p lib-q-ml-kem
  --no-default-features` links on the host and the crate builds for `thumbv7em-none-eabihf` and
  `wasm32-unknown-unknown` without `std`. A build that relied on `lib-q-ml-kem` itself producing
  a `cdylib` must wrap it in its own crate. The `wasm-pack` `cdylib` is the new unpublished
  `lib-q-ml-kem-wasm` crate. The npm package is still `@lib-q/ml-kem` with the same exports, but
  its generated files are now named `lib_q_ml_kem_wasm.*` (was `lib_q_ml_kem.*`): imports of the
  package name are unaffected, deep imports of a file path and integrity pins must be updated.

- **`lib-q-kem`: ML-KEM keys are now validated (FIPS 203 §7.2 and §7.3).** An encapsulation key
  with a non-canonical coefficient, or a decapsulation key that fails the §7.3 check, is refused
  with `Error::InvalidKey`; 0.0.12 accepted it.

- **`lib-q-threshold-raccoon`: stricter signer sets.** A zero share index, a signer subset that
  omits the share's own index, is smaller than the share's threshold, larger than the profile's
  maximum, or holds a zero or repeated index, and shares with different thresholds are refused with
  `RaccoonError::InvalidSignerSet`. `RaccoonError` gained `InvalidSeedEntry` (breaks exhaustive
  matches), `ZeroShareSeeds` now zeroizes on drop and has a `from_pairwise` constructor.

- **`lib-q-fn-dsa-comm`: the `PRNG` trait has a new required method, `wipe`.** FN-DSA key
  generation and signing now clear their seeds and scratch memory.

- **`lib-q-hpke`: `security::test_rng` needs the `test-utils` feature**; `std` no longer enables
  it. It is a fixed-seed generator for tests only.

### Changed — BREAKING (wire format)

- **`lib-q-saturnin`: `SaturninStream` now uses its own domain (14, was 1).** In 0.0.12 its keystream overlapped `SaturninAead`'s under the same key and nonce. Its output changes, and so does that of `lib-q-aead`'s `SaturninSiv` and `lib-q-random`'s `saturnin_det`. Data encrypted with 0.0.12 `SaturninStream` or `SaturninSiv` cannot be decrypted with this release: decrypt it with 0.0.12 and re-encrypt. `SaturninAead`, `SaturninShortAead`, `SaturninHash` and `SaturninQcb` are unchanged.

- **`lib-q-zkp`: Arm A membership proofs now bind a `signal`,** a digest of the payload the proof
  accompanies (`membership_signal`). The public statement is `root ‖ ctx ‖ N ‖ signal`, 136 bytes
  (was 96); `MembershipWitness` has a new field `signal`; `public_statement_bytes`, the verifier
  and the membership AIR helpers take it. 0.0.12 proofs and statements are not accepted.

## 0.0.12 — 2026-11-06

> **Upgrade priority: high for `lib-q-ml-dsa` verifiers.** Verification in 0.0.11 did not enforce
> the FIPS 204 signer-response bound (see Security below). This release is also a hard cutover:
> lib-Q no longer ships SHA-2 in any form, with no compatibility feature (see "Changed — BREAKING").

### Release

- **Lockstep version 0.0.12** for every crate and every `@lib-q/*` npm package, except that
  `lib-q-aegis`, `lib-q-hiae` and `@lib-q/ml-dsa` were not published.
- **First publication** of the npm package `@lib-q/jose`.
- **Trusted publishing only.** crates.io and npm releases authenticate with short-lived OIDC
  credentials (crates.io trusted publishing, npm trusted publishing with provenance). The
  repository holds no registry token, and the token code paths are removed from the publish
  workflows. One approval in the `release` environment gates a release; the publish jobs run in
  the `release-publish` environment, are the only jobs granted `id-token: write`, and still run
  only from a `v*` tag or `main`. (`@lib-q/jose` 0.0.12, a first publication, was published by
  hand and has no provenance.)

### Dependencies

- Every dependency is at its latest compatible release (`cargo update`; no semver-major upgrade
  is available). `crypto-bigint` 0.7.10 and `ctutils` 0.4.8 fix RUSTSEC-2026-0387 and
  RUSTSEC-2026-0385.
- `sha2`, `hmac` and the `fips204` dev-dependency are gone, and with them the last copies of
  `digest` 0.10, `generic-array` 0.14 and `sha3` 0.10 in `Cargo.lock`. Dropping `fips204`
  removes the benchmark comparison against it and the AVX2 diagnostic that verified one
  ML-DSA-44 signature with it; the AVX2 path stays covered byte for byte by the NIST ACVP
  sigGen vectors.
- One dependency is held below its latest release: `minicov` stays at 0.3.8 because
  `wasm-bindgen-test` 0.3.80 requires exactly `=0.3.8`.

### Added

- **`lib-q-aegis` and `lib-q-hiae` (new in the source tree; neither was published with this
  release): AEGIS-256 (RFC 10032) and HiAE (draft-pham-cfrg-hiae-06).** AES-round AEADs for protocols that negotiate them only when both
  peers have AES hardware. `lib-q-aegis` has `Aegis256` (256-bit tag) and `Aegis256Tag128`;
  `lib-q-hiae` has `Hiae`, provisional (its security model excludes repeated forgery attempts; see
  its `SECURITY.md`). Each type implements `Aead` / `AeadDecryptSemantic` and has an allocation-free
  in-place API with a detached tag; `hardware_aes_available()` reports the backend. Both are checked
  against every RFC / draft test vector.
- **`lib-q-intrinsics`: `aes_round` module (features `aes-round`, `aes-round-hw`).** The shared AES
  round for those crates: runtime-selected AES-NI / ARMv8 AES backends and a constant-time
  bitsliced portable round (Boyar-Peralta S-box circuit, no tables).
- **`@lib-q/jose` Node adapter:** RFC 9964 ML-DSA-65 compact JWS
  verification with empty context, AKP import and RFC 7638 thumbprints, OIDC ID
  token claims and HTTPS JWKS rotation handling, and TypeScript declarations.
  `@lib-q/sig` now exports the `MlDsa.ml_dsa_65()` WASM factory, which
  `@lib-q/sig@0.0.11` lacked. `@lib-q/jose` depends on `@lib-q/sig` at exactly the
  same version and is published after it.

### Changed — BREAKING (API)

- **SHA-2 is removed from lib-Q entirely.** lib-Q is post-quantum only and ships no SHA-2, not
  even as an interoperability helper, a FIPS 205 parameter-set family, or a test-vector checksum.
  The `sha2` dependency is gone from every crate and from `[workspace.dependencies]`.
  - **`lib-q-hash`:** removed `Sha224Hash`, `Sha256Hash`, `Sha384Hash`, `Sha512Hash`,
    `Sha512_224Hash` and `Sha512_256Hash`, the matching `HashAlgorithm` variants, and the
    `sha-224` ... `sha-512/256` names from `available_algorithms()`.
  - **`lib-q-types` / `lib-q-core`:** removed `Algorithm::{Sha224, Sha256, Sha384, Sha512,
    Sha512_224, Sha512_256}` and `Algorithm::{SlhDsaSha256128fRobust, SlhDsaSha256192fRobust,
    SlhDsaSha256256fRobust}`, with every registry entry, match arm, security-constant row and WASM
    name for them. `algorithms_by_category(Hash)` now lists the SHA-3/Keccak family it really
    provides, where before it listed only SHA-2. The WASM bindings refuse `sha-256`,
    `slh-dsa-sha256-128f-robust` and the other SHA-2 names as unknown algorithms. The numeric
    discriminants of later `Algorithm` variants shift.
  - **`lib-q-slh-dsa`:** removed the six FIPS 205 SHA2 parameter sets (`Sha2_128s`, `Sha2_128f`,
    `Sha2_192s`, `Sha2_192f`, `Sha2_256s`, `Sha2_256f`) and the `Sha2L1` / `Sha2L35` suites, with
    their WASM names (`sha2-128f` ...), benches, KATs and tests. The `sha2` and `hmac` dependencies
    are gone. The six SHAKE parameter sets are unchanged and still pass the NIST ACVP keyGen,
    sigGen and sigVer vectors; the vendored ACVP files stay byte-identical to upstream and their
    SHA2 groups are skipped. The SPHINCS+ reference KATs are now pinned by the SHA3-256 of each
    response file instead of upstream's SHA-256; each pin was taken in a run that also confirmed the
    upstream SHA-256. The PKCS#8 test checks the SHAKE-128s encoding structurally, because the LAMPS
    draft publishes vectors only for SHA2-128s.
  - **`lib-q-slh-dsa`: `SlhDsaSignature::generate_keypair_with_randomness` and
    `sign_with_randomness[_and_context]` change output.** They expand the caller's randomness with
    SHAKE256 instead of SHA-256, so the same randomness gives a different (still valid) key pair or
    signature than before.
  - **`lib-q-sig`:** removed the SLH-DSA SHA2 rows (`SLH-DSA-SHA256-{128,192,256}f-Robust` and the
    `SlhDsaSha256*` WASM names) and the optional `sha2` dependency of the `slh-dsa` feature.
  - **`lib-q-fn-dsa`:** removed the `HASH_ID_SHA256`, `HASH_ID_SHA384`, `HASH_ID_SHA512` and
    `HASH_ID_SHA512_256` pre-hash identifiers. The SHA3 and SHAKE identifiers remain.
    `SigningKey::sign` now returns `Result<(), UnsupportedHashIdentifier>` and refuses any SHA-2
    identifier (`hashAlgs` arcs 1 to 6, see `HashIdentifier::is_sha2`) without writing a signature,
    so a caller-built SHA-2 OID cannot get around the removal. `VerifyingKey::verify` returns
    `false` for a SHA-2 identifier, so HashFN-DSA signatures over a SHA-2 pre-hash are not
    accepted either. The keygen
    test pins (FFT table, small primes, ntrugen key pairs) are now SHA3-256 digests, taken in a run
    that also confirmed the previous SHA-256 values.
  - **`lib-q-prf`:** the modulus fingerprints in `tests/reference_vectors.txt` are SHA3-256
    (`SHA3_256_P256_LE`, `SHA3_256_P512_LE`), produced by `scripts/gen_prf_kat.py` with Python's
    `hashlib` and checked against lib-q-sha3.
  - **`lib-q-utils`:** the security validator now denies a `sha2` dependency instead of allowlisting
    it, and the classical-crypto allowlist has no `sha2` entries.
  - **`@lib-q/jose` (interop change):** the RFC 7638 JWK thumbprint returned by `importAkpJwk`,
    and used as the default `kid`, is now SHA3-256 instead of SHA-256. RFC 7638 leaves the hash to
    the application. A thumbprint or `kid` computed elsewhere with SHA-256 no longer matches; peers
    must compute SHA3-256 too. In RFC 9278 URI form the hash name is `sha3-256`
    (`urn:ietf:params:oauth:jwk-thumbprint:sha3-256:<thumbprint>`).

  Migration: use `Sha3_256Hash` / `Sha3_512Hash`, SHAKE, or `Kmac256` for keyed use, and the SHAKE
  SLH-DSA parameter sets (`Shake128f` ... / `Algorithm::SlhDsaShake256*`). There is no
  compatibility feature.

- **`lib-q-ml-dsa`: the by-value seed key-generation functions are removed.** The seed is a
  `[u8; 32]`, which is `Copy`, so passing it by value left the caller's copy of the key-generation
  secret on the stack no matter what the callee did with its own. Key generation now only takes the
  seed by reference from a `Zeroizing` buffer, which clears it on drop.
  - Removed `ml_dsa_{44,65,87}::generate_key_pair([u8; 32])` and
    `ml_dsa_{44,65,87}::{portable,avx2,neon}::generate_key_pair([u8; 32])`.
  - `ml_dsa_{44,65,87}::generate_key_pair_from_seed(&Zeroizing<[u8; 32]>)` is the replacement and
    is now available in every feature configuration, not only with `zeroize`. The same function is
    added to the `portable`, `avx2` and `neon` modules.
  - `ml_dsa_{44,65,87}::{portable,avx2,neon}::generate_key_pair_mut` now takes the seed as
    `&Zeroizing<[u8; 32]>` instead of `[u8; 32]`.
  - `zeroize` is now a required dependency of `lib-q-ml-dsa`, and `lib_q_ml_dsa::Zeroizing` is
    always re-exported. The `zeroize` feature is kept: it still turns on clearing signing keys on
    drop and scrubbing key-generation intermediates.

  Migration: replace `generate_key_pair(seed)` with
  `generate_key_pair_from_seed(&Zeroizing::new(seed))`, or better, fill the seed directly into a
  `Zeroizing<[u8; 32]>` so no unprotected copy exists. Key pairs are byte-identical for the same
  seed (NIST KATs, ACVP and the interop vectors are unchanged). In-repo callers (`lib-q-sig`,
  `lib-q-sca-test`, examples, benches and tests) are migrated. `lib-q-sig`'s
  `MlDsa::generate_keypair_with_randomness` keeps its signature and now moves the seed into a
  `Zeroizing` buffer before key generation.

### CI

- Every CI cache key is built from SHA3-256 fingerprints (toolchain, feature strings and the
  tracked `Cargo.lock` files) instead of `sha256sum` and GitHub's SHA-256 `hashFiles()`.
  `scripts/build-wasm.ps1` writes `.wasm.sha3-256` checksum files, and the HQC KAT comparison
  script hashes with SHA3-256. The only SHA-2 the repository computes itself is the
  browser-mandated SHA-384 Subresource Integrity manifest of the npm packages; cargo's own
  `Cargo.lock` checksums are noted in `docs/security.md`.
- Run libQ CI on GitHub-hosted runners only. The setup is documented in
  `CI_CD_SETUP.md`.
- Pin external workflow and composite actions to immutable commits, migrate
  legacy artifact uploads to the GitHub-supported backend, and remove internal
  tracking references from public workflow/action YAML. Downstream Rust source
  consumers are unchanged.

### Documentation

- **Radar disposition for IACR ePrint 2025/1220 (RoK and Roll — verifier-efficient random
  projection for `Õ(λ)`-size lattice SNARKs).** Documentation only; no code,
  wire-format, dependency, or test change. The IACR ePrint feed's classifier flagged the paper "medium
  relevance — Zero-knowledge & credentials", which is topically right (same Module-SIS bounded-
  norm-linear-relation family `lib-q-lattice-zkp` already proves) but not an adopt candidate now:
  the paper's `Õ(λ)` structured/unstructured random-projection RoK chain only pays for its
  overhead once the witness dimension `m` is large and asymptotic, whereas this crate's frozen
  wire v0 profiles fix `witness_len() ∈ {2, 3}` ring elements (`src/params.rs`, `src/profile.rs`)
  and already meet their byte budgets with a direct Σ-protocol (measured KATs 2558/3977/4009 B
  against 4096 B / 131072 B budgets). Recorded the relation mapping (`src/sigma/{opening,linear,
  norm,accumulator,hierarchical,amortise}.rs`) and a verified-vs-inferred provenance split in
  [`lib-q-lattice-zkp/docs/radar-2025-1220-rok-and-roll.md`](lib-q-lattice-zkp/docs/radar-2025-1220-rok-and-roll.md).

- **Radar disposition for IACR ePrint 2026/1444 (compressed post-quantum silent OT from
  isogenies).** Documentation only; no code, wire-format, dependency, or test
  change. The IACR ePrint feed's classifier flagged it "medium relevance — Post-Quantum OT", which is
  accurate: unlike ePrint 2023/1435 below, this construction is genuinely post-quantum (isogeny
  group action with a QROM proof), so it is **not** rejected on threat-model grounds. It is
  dispositioned **out of scope / not adopted** because `lib-q` ships no oblivious-transfer / PCF /
  secure-computation layer for it to feed, no isogeny / group-action arithmetic to build it on,
  and its security rests on a newly-introduced, non-standardized assumption (the *parallelization
  problem with auxiliary inputs*). Recorded the rationale, the paper's claimed results, and a
  verified-vs-inferred split in a new
  [`docs/radar/eprint-2026-1444-isogeny-silent-ot.md`](docs/radar/eprint-2026-1444-isogeny-silent-ot.md),
  and cross-linked it from [`lib-q-prf/DESIGN.md`](lib-q-prf/DESIGN.md) (the nearest in-tree
  neighbor — a plain, non-oblivious PRF).

- **Radar disposition for IACR ePrint 2023/1435 (identity-based matchmaking
  encryption).** Documentation only; no code, wire-format, dependency, or test change.
  The IACR ePrint feed's classifier flagged the paper "high relevance (identity-based
  encryption)", but it is out of scope: `lib-q` ships no IBE/IB-ME or pairing arithmetic, and
  the paper's concrete scheme rests on the Bilinear Diffie–Hellman assumption (pairing/DL,
  broken by Shor), contradicting the post-quantum threat model. Recorded the rationale in a
  new [`docs/radar/eprint-2023-1435-ib-me.md`](docs/radar/eprint-2023-1435-ib-me.md) and added
  a "Forbidden identity-based / pairing-based public-key schemes" subsection to
  [`docs/security.md`](docs/security.md) pointing at it.

- **Radar disposition for IACR ePrint 2026/1003 (blockchain access control with hidden
  attributes and policies).** Documentation only; no code, wire-format,
  dependency, or test change. The IACR ePrint feed's classifier flagged the paper "medium relevance
  (zero-knowledge & credentials)". It is topically on-radar (hidden attributes + hidden policy
  + a publicly verifiable inner-product satisfaction proof is the `lib-q-lattice-zkp` anon-cred
  domain), but out of scope: its entire asymmetric/ZK stack is classical discrete log —
  multi-generator Pedersen commitments, Schnorr signatures, and a Bulletproof inner-product
  argument over Ristretto255 (`curve25519-dalek`/`ed25519-dalek`/`bulletproofs`), all broken by
  Shor and hard-blocked by [`scripts/security_check_classical_crypto.py`](scripts/security_check_classical_crypto.py).
  `lib-q-lattice-zkp` already proves the same class of committed-vector inner-product relation
  over post-quantum Ajtai commitments (`src/sigma/linear.rs`, QROM Fiat–Shamir). Recorded the
  rationale, the "IPA is modeled not implemented" reproducibility caveat, and a verified-vs-
  inferred provenance split in
  [`lib-q-lattice-zkp/docs/radar-2026-1003-hidden-attr-access-control.md`](lib-q-lattice-zkp/docs/radar-2026-1003-hidden-attr-access-control.md).

### Security

- **`lib-q-ml-dsa`: verification now enforces the FIPS 204 signer-response bound.** FIPS 204
  Algorithm 8 rejects a signature when `||z||_inf >= gamma1 - beta`. `verify_internal` for all
  three parameter sets compared against `2 * gamma1 - beta` instead. A decoded `z` always lies in
  `[-gamma1 + 1, gamma1]`, so that check could never fire and signatures with `z` coefficients in
  `[gamma1 - beta, gamma1]` reached the commitment-hash comparison instead of being rejected on
  the norm. The bound is now `gamma1 - beta` on every backend (portable, AVX2, NEON share the
  generic verifier), including the pre-hashed HashML-DSA entry points. The same defect is
  described as V8 in Kobeissi, "Verification Theatre" (IACR ePrint 2026/192), and was inherited
  from upstream libcrux. Valid signatures are unaffected: honest signing already rejects any
  `z` outside the bound, and all KATs are unchanged. New test:
  `lib-q-ml-dsa/tests/verify_signer_response_bound.rs`.
- **`lib-q-ml-dsa` / `lib-q-ml-kem`: clear more secret material after key generation.** No change
  to any key, signature or ciphertext (all KATs unchanged).
  - `lib-q-ml-dsa` (`zeroize` feature): `MLDSASigningKey` now implements `Zeroize` and
    `ZeroizeOnDrop` and clears its bytes when dropped. Key generation borrows the seed through
    the whole internal call chain instead of copying it at each layer, writes the signing key in
    place instead of through a temporary array, and clears s1, s2, t0 and the NTT form of s1
    before returning.
  - `lib-q-ml-dsa`: new `ml_dsa_{44,65,87}::generate_key_pair_from_seed(&Zeroizing<[u8; 32]>)`
    and a `Zeroizing` re-export. It replaces the by-value `generate_key_pair`, which is removed
    (see "Changed — BREAKING (API)" above).
  - `lib-q-ml-kem`: K-PKE key generation clears sigma, s, e and the NTT form of e. `G` clears its
    64-byte hash output, and the RNG path of key generation clears `d` and `z`. The CBD sampler
    clears each PRF output block. `Polynomial` and `PolynomialVector` implement `Zeroize`.

- **`lib-q-cb-kem`: documented a published physical power/EM key-recovery side-channel on the
  Berlekamp–Massey decoder (IACR ePrint 2025/2043).** Documentation only — no code, wire-format, or
  test-behaviour change. The decapsulation decoder (`src/bm.rs::bm` + `src/gf.rs::gf_mul`) is a
  direct port of the Classic McEliece reference decoder the paper attacks: with a weight-1 chosen
  ciphertext the discrepancy loop multiplies a *fixed* secret Goppa support element `αᵢ` by
  `GFBITS` (12/13) syndrome-derived words each iteration, which a template attack recovers from a
  single power trace per coefficient. Instruction-level constant time, implicit rejection (BM runs
  before the validity check), and codeword masking do **not** mitigate it, and the authors report
  no low-overhead countermeasure. Recorded in `lib-q-cb-kem/README.md` (§ *Side-channel scope*), and
  the crate's deliberate exclusion from the timing/TVLA self-cert harness is noted in
  `docs/sca-self-certification.md`. The two README claims a reader could over-read as physical-SCA
  resistance ("constant-time on software instruction level"; "secure, production-ready … with
  comprehensive security validation") were scoped accordingly.

## 0.0.11

> **Upgrade priority: high for `lib-q-ml-dsa` consumers.** The published 0.0.10 `lib-q-ml-dsa`
> panics out of bounds on an attacker-crafted signature, reachable from the public `verify` entry
> point (see Security below). Anyone verifying untrusted ML-DSA signatures should move to 0.0.11.

### Security

- **`lib-q-ml-dsa`: signature verification panicked out of bounds on an attacker-crafted hint
  block — remote DoS, present in the published 0.0.10.** FIPS 204 Algorithm 21 (HintBitUnpack)
  rejects when `y[omega + i] < Index` or `y[omega + i] > omega`; both bounds are on the *current*
  row's counter. The code instead tested `previous_true_hints_seen > max_ones_in_hint`, one
  iteration stale — `previous` only ever holds a value some earlier round already accepted, so the
  largest counter was never checked at all. That unchecked counter then drives
  `for j in previous..current`, indexing `hint_serialized[j]`; being a byte it reaches 254 into a
  buffer of length `omega + k`. Reproduced in **release** against the public entry point, with no
  debug assertions involved:

  ```text
  ml_dsa_65::verify(&vk, b"msg", b"", &sig)
  panicked at encoding/signature.rs:105: index out of bounds: the len is 61 but the index is 61
  ```

  Any peer verifying untrusted ML-DSA signatures could be killed by a single crafted 3309-byte
  message; ML-DSA-44 and ML-DSA-65 were both confirmed. The same input now returns
  `Err(MalformedHintError)`. Fixed in `2bd658c`.

  The regression test was landed red, and its *first* version was vacuous — it passed with the bug
  reintroduced, because a counter of only `omega + 1` is caught on the next iteration by the very
  stale check being removed. The committed test pushes the first row's counter past `omega + k` so
  the copy loop actually walks off the end, and keeps the counter bytes strictly increasing so the
  monotonicity check cannot fire first and mask it. Coverage was then extended to all three
  parameter sets (`ae289ab`, which found ML-DSA-87 had never been tested) and to a counter
  overflowing in a **later** row rather than only the first (`c43b0d8`).

- **`lib-q-random`: `LibQRng::fill` no longer strands key material on the heap.** It allocated
  `vec![0u8; total_bytes]`, filled it with CSPRNG output, copied into `dest`, and dropped it
  **without** zeroizing, leaving a copy of every generated key in freed heap memory. This defeated
  correct-looking call sites — `Zeroizing::new([0u8; 32])` protects the destination while `fill`
  stranded the same 32 bytes elsewhere. Fixed by removing the intermediate rather than scrubbing
  it: CSPRNG output is now written straight into `dest`'s backing memory, because a scrub is
  best-effort against a reallocating allocator whereas having no intermediate is a property. A
  counting `#[global_allocator]` in a dedicated test binary now bounds allocation *size* so a
  reintroduced `vec![0u8; total_bytes]` fails. No exploit is claimed. Fixed in `6e750e7`.

### Changed — BREAKING (wire format)

- **`lib-q-blind-pcs`: commitment hash moved from SHA-256 (`sha2`) to SHA3-256 (`lib-q-sha3`).**
  A classical hash had no place in a post-quantum library; the `sha2` dependency is removed.
  Every commitment changes: those published in 0.0.6-0.0.10 do not verify under this code and
  there is no compatibility flag. `verify` also switched from a short-circuiting `zip().all()`
  comparison to `subtle::ConstantTimeEq`.

- **`lib-q-saturnin`: Saturnin-QCB now conforms to Algorithm 1 of the QCB paper.** Every QCB
  ciphertext changes; nothing produced by 0.0.8 or earlier decrypts under this code, and there is
  no compatibility flag (keeping the old construction reachable would keep the forgery below
  reachable).

  The mode was built from the "An Update on Saturnin" note alone. That note's Figure 1 is
  captioned "Saturnin-QCB, **encryption**" and shows only the message path — the tag and the
  associated data are in the QCB paper's Figure 3, which the note does not reproduce — so the
  previous code inferred the tag and AD handling from a figure that does not contain them. The
  normative source is Bhaumik, Bonnetain, Chailloux, Leurent, Naya-Plasencia, Schrottenloher and
  Seurin, *QCB: Efficient Quantum-secure Authenticated Encryption*, ASIACRYPT 2021 (full version
  IACR ePrint 2020/1304), Algorithm 1 plus its *Instantiation with Saturnin* paragraph.

  Three divergences are fixed:

  - **The nonce is back in the associated-data tweak.** AD tweaks previously zeroed the nonce
    field, making the AD's whole contribution to the tag a nonce-independent constant. The paper
    forbids exactly this (Section 5, *Avoiding Quantum Attacks*: "It is important to include the
    IV in the tweak when processing the AD. Otherwise, there is a quantum forgery attack based on
    Deutsch's algorithm."), which is the Q2 unforgeability QCB exists to provide over
    Saturnin-CTR-Cascade. It also gave a **purely classical** forgery whenever a nonce repeated:
    two encryptions under one nonce with associated data `A` and `A'` reveal
    `Σ(A) ⊕ Σ(A')`, and XORing that offset into the tag of any later genuine ciphertext under any
    fresh nonce relabels it from `A` to `A'` and verifies. Regression-tested end to end by
    `tests/qcb_spec.rs::ad_difference_does_not_transfer_across_nonces`.
  - **Five domain separators, not three.** The paper fixes `D = 9, 10, 11, 12, 13`; two of the
    three libQ used were assigned to the wrong roles. Now: `9` full message block (line 5), `10`
    final padded message block (line 7), `11` full AD block (line 10), `12` final padded AD block
    (line 12), `13` tag/checksum (line 13). Previously `10` was the tag and `11` covered the final
    padded AD block as well as the full ones. The final padded message block and the tag also move
    to tweak index `l` (the last full block's index) as Algorithm 1 specifies.
  - **Empty associated data now absorbs one padded block.** Algorithm 1 line 12 is unconditional,
    so `pad(A_*) = 10*` is absorbed even when `A` is empty; the previous code short-circuited to
    zero. This is the only throughput change in the fix (+1 Saturnin call per empty-AD message).

  `tests/qcb_spec.rs` checks `SaturninQcb::encrypt` against an independent transcription of
  Algorithm 1 over a 63-case length sweep, and the five pinned self-consistency vectors in
  `qcb::tests::pinned_kat_vectors` were regenerated. QCB remains an OCB-family mode, so nonce
  reuse remains catastrophic for confidentiality. At the time of this fix QCB was still not
  key-committing; the CMT-1 break in `tests/key_commitment.rs` has since been closed in this same
  unreleased cycle by the CTX transform (next entry).

- **`lib-q-saturnin`: Saturnin-QCB tags are now key-committing via the CTX transform (RED,
  pending cryptographer sign-off).** The demonstrated CMT-1 break (one ciphertext accepted under
  two distinct keys; 200/200 instances broken in closed form) is closed by wrapping the tag:
  `T' = SaturninHash(LABEL ‖ K ‖ N ‖ T ‖ A)`, `LABEL = b"libq.saturnin.qcb.ctx.v0"` — CTX (John
  Chan and Phillip Rogaway, *On Committing Authenticated-Encryption*, ESORICS 2022, ePrint
  2022/1260, Fig. 2 / Theorem 2), instantiated with Saturnin-Hash. **Breaking (wire format):**
  every QCB tag changes; nothing produced by earlier code verifies under this code, and there is
  no compatibility flag. **Claimed, not proven:** the target is CMT-4, capped by Saturnin-Hash's
  designer-claimed collision resistance of 2^112 classical / ~2^75 quantum. That is the designers'
  claimed *floor*, not the generic bound: the best-known generic classical cost is 2^128 by the
  birthday bound (spec §5.4.1), and they claim below it for margin ("additional constant factors
  that these bounds do not take into account, which is why our final security claims are reduced").
  It is not a NIST-LWC floor. The
  transform is proven but the instantiation is RED pending cryptographer sign-off on named
  obligations recorded in `lib-q-saturnin/src/commit.rs` (the published bound; Theorem 2's
  length-preserving assumption versus QCB's `10*` padding; and whether CTX∘QCB preserves QCB's
  Q2 security — CTX's proof is classical-ROM). The old CMT-1 attack is retained as a regression
  test in `lib-q-saturnin/tests/key_commitment.rs` and was shown able to fail. `SaturninShortAead`
  remains non-committing by design. Details: `lib-q-saturnin/CHANGELOG.md`.

  **UPDATED later in this same unreleased cycle — two statements above were true when written and
  are not now.** (1) *"`SaturninAead` (CTR-Cascade) is not covered"* is superseded: CTX was
  extended to CTR-Cascade as `SaturninAeadCtx`, which is the mode every product actually uses, so
  the committing transform now sits on the reachable path and not only on opt-in QCB. (2) *"three
  named obligations"* is superseded by **five**: the 2026-08-07 primary-source review added **L-1**
  (Chan–Rogaway's Theorem 3 is single-user and single-verification-query) and **RK-1** (the spec
  grants related-key resistance for "a small number of keys" while QCB uses up to `2^95`), narrowed
  S-2 without closing it, and widened Q-1. Nothing was closed. A separate obligation, **Q-2**, lands
  on the base CTR-Cascade mode rather than on the transform. Note also that `~2^75` is the
  `M_q → T` corner of the designers' actual claim `T^5 × M_q < 2^448`, not a scalar bound.

- **HQC-192 and HQC-256 public keys shrink by 8 bytes**, to the sizes the specification requires:
  `4522 → 4514` and `7245 → 7237`. HQC-128 is unaffected (already 2241).

  The old sizes were the HQC **round-3 (2020)** values, which carried a 40-byte seed. HQC-128 was
  migrated to the 2025 32-byte-seed format and the other two parameter sets were not, so
  `hqc_pke.rs` derived the vector length from `PUBLIC_KEY_BYTES - 32` instead of
  `VEC_N_SIZE_BYTES` and left 8 bytes of zero padding on the end of every key. The padding was
  inert — it was never read — so this was an interoperability defect, not a correctness or
  security one.

  **What moves.** The whole public key is absorbed into `hash_h`, so this changes the public key,
  the NIST secret key, the ciphertext **and the derived shared secret** for HQC-192/256. Keys
  stored at rest convert losslessly by truncation (`pk[..4514]` / `pk[..7237]`); the removed bytes
  are zeros. Live peers on either side of the change do not interoperate.

  **What it buys.** libQ previously rejected any public key that was not 4522/7245 bytes, so it
  could not read a conforming HQC key from any other implementation — there was no interoperability
  to lose, only self-compatibility with previously stored libQ keys.

  The sizes are now derived (`kem_public_key_bytes(n_bits) = 32 + n_bits.div_ceil(8)`) rather than
  written as literals, and `lib-q-hqc/tests/pk_wire_length_conformance.rs` asserts the relation
  against `VEC_N_SIZE_BYTES` instead of restating a constant. The previous guard in
  `params_correct.rs` compared a constant to its own definition and passed when the value was
  falsified to 9999.

- **`lib-q-zk-encryption-proof`: the narrow proof tiers now challenge on the whole statement, so
  their proof bytes change.** `assemble_e_provenance_{prover,verifier}` and
  `assemble_r3a_f_provenance_{prover,verifier}` derived the Fiat–Shamir challenge from the
  ciphertext alone (`derive_zetas(ct)`), while the full tier derived it from `(pk_digest ‖ ct)`.
  All six now use the shared `statement_zetas(pk_digest, ct)`, so the multi-target separation the
  crate documents (the "H4 transcript half") holds for every tier rather than one of three.
  **Breaking:** a proof produced by earlier code does not verify under this code and vice versa.
  No KAT in this repo pinned the old transcript, and the crate is RED/unsigned and pre-1.0, so no
  compatibility path is provided. `encryption_proof::tests::all_tiers_absorb_pk_digest_into_zeta`
  pins the new derivation and was shown to fail against each of the four old call sites
  individually. The older relation layer (`prove::{prove,verify}_relation_layer`) still derives
  the challenge from the ciphertext alone; there the public key enters the verifier as an explicit
  `t0` argument, and unifying it is tracked separately.

### Changed — BREAKING (API)

- **`lib-q-random`: `LibQRng::fill<T>`'s bound moves from `T: Copy + Default` to a new sealed
  `T: FillableBytes`**, implemented for the integer primitives only. `fill` reinterprets the
  destination as bytes and overwrites it with CSPRNG output, which is sound only if *every* bit
  pattern is a valid `T`. `Copy + Default` is a different property, and it admitted precisely the
  types this function must not fill: `bool` is `Copy + Default` but only `0x00`/`0x01` are valid,
  so a random `0x37` is UB at creation, before anything reads it; `char` must be a Unicode scalar
  value, which most random 4-byte patterns are not. The bound read as "any simple value type", and
  the two most obvious simple value types it admitted were the two it could not legally accept.

  This was pre-existing rather than introduced by the heap fix above — the old implementation wrote
  through the same kind of cast under the same bound. The trait is **sealed**: the validity claim
  is not checkable from outside the crate, so outside crates may not assert it. `f32`/`f64` and
  `NonZero*` are deliberately excluded and explained in the trait docs. Two `compile_fail` doctests
  pin that `bool` and `char` are rejected.

  Who this breaks: any external caller instantiating `fill` at a non-integer `T` — exactly the set
  of callers currently in undefined behaviour, so the break is the point; they get a compile error
  instead. No in-repo caller is affected. Landed in `a5fd6b2`.

- **`lib-q-core`: `TimingValidator::constant_time_select`/`constant_time_assign` tighten their
  generic bound from `T: Copy` to `T: subtle::ConditionallySelectable`**, which `subtle` implements
  for the integer types but not for arbitrary `Copy` types. This is the visible half of the
  constant-time fix below; no in-tree caller used these methods.

### Added

- **`lib-q-zk-encryption-proof`: gated partial-decap entry points that compose all three
  threshold-KEM closures.** (Closure A is withdrawn: that proof discloses `μ`, see the advisory at
  the top.) `gated_partial_decap_masked_budgeted` and
  `gated_partial_decap_authenticated_budgeted` combine closure A (the ZK proof-of-knowledge of
  `μ`), closure B (the encapsulator authenticator) and closure C (`DecapBudget`) in one call.
  The authenticated variant checks the MAC **before** verifying the STARK, deliberately, so an
  unauthenticated caller cannot force a full proof verification; the ordering is documented at the
  call site. `budgeted_gate_charges_budget_on_success` pins that a successful gated decap actually
  charges the budget, and was mutation-verified. Landed in `a8561f1` and `3bb92b5`.

  These entry points remain **RED / pending human cryptographer sign-off**, like the rest of the
  crate; nothing here upgrades that status.

- **`lib-q-ml-dsa`: WASM binding for ML-DSA-65 (`wasm` feature, `src/wasm.rs`).** Closes the one
  gap in the wasm PQ surface — ML-KEM-768 (`lib-q-ml-kem`), Saturnin (`lib-q-aead`), HPKE
  (`lib-q-hpke`) and SLH-DSA (`lib-q-slh-dsa`) already shipped `wasm-bindgen` exports; ML-DSA had
  none. Exposes `generateKeyPair` / `sign` / `verify` for the Grid PQ suite's standard signature
  scheme, drawing key-generation and per-signature randomness from the platform's secure RNG
  (never a fixed seed — the crate's other ML-DSA-44 example remains a deterministic demo and is
  unaffected). The signing key is copied to `JavaScript` as a `Uint8Array` from a
  `zeroize::Zeroizing` buffer, mirroring `lib-q-ml-kem`'s wasm secret-handling convention. Gated
  in `scripts/wasm-size-check.sh`.

### Changed

- **Dependency floors raised to the versions already resolving**, so the declared minimums stop
  understating what is actually built and tested: `wasm-bindgen` 0.2.122 → 0.2.127, `js-sys` /
  `web-sys` 0.3.99 → 0.3.104, `wasm-bindgen-test` 0.3.72 → 0.3.77, `zeroize` 1.8.2 → 1.9.0,
  `hybrid-array` 0.4.12 → 0.4.14, `crypto-bigint` 0.7.4 → 0.7.5, `aes` 0.9.1 → 0.9.2,
  `once_cell` 1.21.3 → 1.21.4, `libm` 0.2.15 → 0.2.16, `block-buffer` 0.12.0 → 0.12.1, plus
  `rand`, `serde`, `serde_json`, `der` and `defmt` patch bumps. No dependency was a major version
  behind, and the resolved graph is unchanged by the floor bumps themselves.

- **The two `[patch.crates-io]` vendored crates were re-justified rather than assumed.** Both
  remain necessary and both are already at the latest upstream release, so there is nothing to
  move to. `proc-macro-error2` still hits E0365 (rust-lang/rust#127909); note that on current
  nightly the registry copy *compiles*, because E0365 was demoted to a future-incompatibility
  lint — it is the same defect on its way back to a hard error, not a fixed one, so a green build
  is not grounds to drop the patch. `dudect-bencher` still declares `clap ^2` with default
  features upstream, and the vendor is what keeps `atty` and `ansi_term` out of `Cargo.lock`
  entirely. The reasoning is recorded inline in the root `Cargo.toml`.

### Fixed

- **`lib-q-core`: `TimingValidator::constant_time_select`/`constant_time_assign`/`constant_time_copy`
  were a plain `if`/`else` — not constant time, despite the crate's docs and name claiming
  otherwise, in the crate whose stated job is validating that property. Reimplemented branchlessly
  on `subtle::ConditionallySelectable` (see the API break above). A dispatch-canary test
  (`select_and_assign_dispatch_through_subtle_not_a_branch`) now pins the branchless path — it was
  shown to fail against the old `if`/`else` bodies. The methods still take a `bool`, so the caller
  is responsible for deriving that `bool` in constant time; the doc comments now say so.

- **`lib-q-hqc --features simd-avx2` no longer fails to compile off x86_64.** An AVX2-only import
  was gated on the feature alone with no `target_arch` guard, so enabling it for `wasm32` or
  `aarch64` produced `error[E0432]: unresolved import crate::simd::Avx2`. No CI job built that
  combination — the wasm gate only checks default features — so a new `hqc-simd-avx2-arch-gate`
  job builds both targets directly.

- **`lib-q-saturnin`'s `SaturninCore` no longer computes a non-Saturnin permutation** at
  `(rounds = 16, domain = 7 | 8)`. Hand-copied constant tables stored `RC0`/`RC1` transposed
  relative to how the round function reads them. No shipped output was affected — those two
  configurations are only ever used by the hash, which runs on a different core — and the fix is a
  pure deletion in favour of the specification's LFSR. See `lib-q-saturnin/docs/HARDWARE.md`.

## 0.0.10

> **Every libQ version prior to 0.0.10 is being yanked from crates.io as part of this release.**
>
> The yank sweep is a credentialed step performed immediately after the tag is published, so there
> is a short window in which this release exists and the older versions are not yet yanked. Read
> this as a statement of intent for that window, not as a claim about registry state at the instant
> you fetched it.
>
> This is deliberate and applies to all crates, not only the withdrawn ones. Releases 0.0.6-0.0.9
> carry defects that this release fixes, including a non-constant-time HQC decapsulation path, an
> aarch64 ML-DSA masking function that was not SHAKE256, an HPKE Auth mode whose tag did not
> authenticate the sender, and two predictable nonce/RNG sources reachable from safe public API.
> See the Security section below.
>
> Yanking does **not** break existing builds — an already-resolved `Cargo.lock` continues to work.
> It prevents new resolution onto an affected version. If a pre-0.0.10 libQ crate appears in your
> lockfile, upgrade rather than relying on resolution to fail.
>
> npm deprecation is a separate action and is tracked independently; a yanked crate does not imply
> a deprecated npm package.

### Removed

- **`lib-q-double-kem` deleted from the workspace.** The crate misimplemented its cited
  construction (Maul, ePrint 2025/1755): its second KEM leg derived the shared secret from
  transmitted wire bytes and the public `ek_b` alone, so the second decapsulation key was never
  required by either party. It therefore delivered plain ML-KEM-768 security — no dual-key
  property — at 1260 wire bytes where a single ML-KEM-768 ciphertext (`lib-q-ml-kem`) delivers the
  same security in 1088. The paper's construction itself is sound; this implementation of it was
  not, and it is deleted rather than repaired. Its only known consumer retracted the mode and
  permanently rejects its wire id (`kem_id = 8`).
- Removed with it: the `lib-q-double-kem/` sources (the `fuzz/` exclude entry at `Cargo.toml` was
  already stale — no fuzz crate existed), both root `Cargo.toml` workspace entries (`members` and
  the fuzz `exclude`), its `Cargo.lock` entry, the publish-readiness / `test-matrix` /
  `wasm-validation` / `wasm-bindgen-smoke` rows and feature selector in
  `.github/workflows/ci.yml`, the `cd.yml` crates.io and npm publish rows, both operator fallback
  scripts (`scripts/publish-crates-io-ordered.ps1`, `scripts/publish-npm-ordered.sh`),
  `export/kat-vectors/double-kem-v1.json` and its `scripts/export-primitive-kat-vectors.sh` copy
  step, the crate's entries in `scripts/ci-guard-primitive-banned-terms.sh` and
  `scripts/wasm-size-check.sh`, and the `DoubleKemEncapResult` type declaration from
  `npm/lib-q-types/index.d.ts`. Publish matrices are decremented accordingly: crates.io 80 → 79,
  npm 30 → 29. `README.md`, `docs/npm-coverage.md`, `docs/npm-packages.md` and
  `docs/npm-wasm-api.md` now describe it as removed; `docs/npm-coverage.md` also gains the
  previously-missing `@lib-q/threshold-kem-lattice` row so its stated npm package map agrees with
  `cd.yml`.
- **No published version of this crate should be trusted for dual-key custody.** The published
  `0.0.7` crates.io and npm artifacts are not yet yanked (operator decision pending); treat
  anything derived through them as plain ML-KEM-768 security, never as two-key custody.
- **`lib-q-threshold-sig` deleted from the workspace.** Following the withdrawal recorded below, the
  crate has been removed outright rather than kept as a fail-closed shell. Its defect was structural
  — the design rests on no hardness assumption, so there was no patch to make and nothing for a
  future revision to build on. Keeping a withdrawn crate in the tree only invited someone to
  "re-enable" it. The threshold-signature capability is served by **`lib-q-threshold-raccoon`**
  (lattice, stated hardness assumption, consumes `lib-q-dkg` shares); it is not wire-compatible, so
  keys and signatures must be regenerated.
- Removed with it: the `lib-q-threshold-sig/` sources and its out-of-workspace `fuzz/` crate, both
  root `Cargo.toml` workspace entries (`members` and the fuzz `exclude`), its `Cargo.lock` entry,
  the `test-matrix` / `wasm-validation` / `wasm-bindgen-smoke` rows and feature selector in
  `.github/workflows/ci.yml`, `export/kat-vectors/threshold-sig-pop-v1.json` and its
  `scripts/export-primitive-kat-vectors.sh` copy step, the crate's entry in
  `scripts/ci-guard-primitive-banned-terms.sh`, and the `ThresholdSig*` type declarations from
  `npm/lib-q-types/index.d.ts`. `README.md`, `docs/npm-coverage.md`, `docs/npm-packages.md` and
  `docs/npm-wasm-api.md` now describe it as removed rather than as a withdrawn workspace member.
  Publish paths needed no change — the withdrawal had already dropped it from every `cd.yml` matrix
  and from `scripts/publish-npm-ordered.sh`, and npm package counts are unaffected because
  `@lib-q/threshold-sig` was already out of `publish-wasm-packages`.
- **Supersedes the "Changed" notes below**, which described the crate as remaining a workspace
  member compiled and CI-gated to keep the withdrawal verified, and its CI rows as deliberately
  left in place. That is no longer the case: with the crate deleted there is nothing to fail
  closed and nothing to verify, so those rows were removed too (a matrix row naming a package that
  does not exist fails CI). Its link to `lib-q-threshold-sig/README.md` no longer resolves for the
  same reason; the analysis it pointed to is preserved in this file and in the commit that
  withdrew the crate. The rest of the withdrawal entry stands as written.
- **No published version of this crate was ever sound.** Do not reinstate it from git history or
  install any previously published `lib-q-threshold-sig` / `@lib-q/threshold-sig` artifact. The
  guidance in the withdrawal entry below still applies in full to anyone who used it.
- `lib-q-dkg`'s documentation previously described its share/key shapes as mirroring
  `lib-q-threshold-sig`; it now names `lib-q-threshold-raccoon`, which is the signer that actually
  consumes those shares. `lib-q-dkg`'s own types and wire format are unchanged.
- **`lib-q-threshold-kem` deleted from the workspace.** `partial_decap` returned the party's raw
  Shamir share, so `t` partials reconstructed the underlying ML-KEM-768 decapsulation key in full.
  ML-KEM decapsulation is a non-linear function of the decapsulation key, so a Shamir-shared `dk`
  admits no correct partial-decapsulation function at all — a structural defect, not a parameter or
  implementation bug, so it cannot be patched, only replaced. **`lib-q-threshold-kem-lattice`** is
  the successor (dual-Regev / GPV KEM over a BDLOP-committed `lib-q-dkg` key, FO⊥ + flooding
  hardened) and remains in the workspace, untouched by this change; it is not wire-compatible, so
  ciphertexts must be regenerated.
- **`lib-q-fhe` deleted from the workspace.** `decrypt` never read the key: it computed
  `body[i] - mask[i]`, and both `body` and `mask` are public ciphertext fields, so "decryption" was
  public-data arithmetic with no confidentiality. `mask` is load-bearing for `eval`
  (`MulConstant` scales it, `AddCiphertext` adds them), so removing it as a fix would require a
  real RLWE rewrite of the whole scheme — a structural defect, so the crate is deleted rather than
  repaired.
- Removed with both: the `lib-q-threshold-kem/` and `lib-q-fhe/` sources (the
  `lib-q-threshold-kem/fuzz` exclude entry at `Cargo.toml` was already stale — no fuzz crate
  existed), both root `Cargo.toml` workspace entries (`members` and the fuzz `exclude`), their
  `Cargo.lock` entries, the `publish-readiness` / `test-matrix` / `wasm-validation` /
  `wasm-bindgen-smoke` rows and feature selectors in `.github/workflows/ci.yml` (already dropped
  from every `cd.yml` matrix and from `scripts/publish-crates-io-ordered.ps1` in a preceding commit
  on this branch), the remaining rows in `scripts/publish-npm-ordered.sh`,
  `export/kat-vectors/threshold-kem-v1.json` and its
  `scripts/export-primitive-kat-vectors.sh` copy step (`lib-q-fhe` had no KAT export), the crates'
  entries in `scripts/ci-guard-primitive-banned-terms.sh` and `scripts/wasm-size-check.sh`, and the
  `Fhe*` / `ThresholdKem*` type declarations from `npm/lib-q-types/index.d.ts`. Publish matrices are
  decremented accordingly: crates.io 79 → 77, npm 29 → 27. `README.md`, `docs/npm-coverage.md`,
  `docs/npm-packages.md`, `docs/npm-publish.md` and `docs/npm-wasm-api.md` now describe both as
  removed; `lib-q-threshold-kem-lattice/README.md` and its `dev/conformance/integration/`
  LIBQ_API.md no longer link to the deleted sibling.
- **No published version of either crate should be trusted.** The published `0.0.6`–`0.0.9`
  crates.io and npm artifacts for both `lib-q-threshold-kem` and `lib-q-fhe` remain installable —
  yanking is an operator decision pending, not yet done. Treat any transmitted or logged set of `t`
  `lib-q-threshold-kem` partial-decapsulation shares as full disclosure of the ML-KEM-768
  decapsulation key, and any `lib-q-fhe` ciphertext as providing no confidentiality at all: anyone
  who can see `body` and `mask` can recover the plaintext. Sources are archived (not merely
  deleted) for forensic reference outside the repository.

### Security

- **`lib-q-threshold-sig` WITHDRAWN.** The crate is not a signature scheme and never provided any
  security: its published verifying keys were the private Shamir shares, its group key was the
  master secret recoverable from public data, and verification contained no secret input. The
  defect is structural, not a matter of parameters — see
  [`lib-q-threshold-sig/README.md`](lib-q-threshold-sig/README.md) for the analysis (deliberately
  without forgery steps). `keygen_shares`, `sign_round1`, `sign_round2`, `aggregate`, `verify`,
  `identify_abort`, and `proactive_refresh` now return `ThresholdSigError::SchemeWithdrawn`
  unconditionally and are `#[deprecated]`; the vulnerable construction has been deleted from the
  source rather than feature-gated, so it cannot be re-enabled by any downstream feature
  unification. All `@lib-q/threshold-sig` WASM exports throw.
- **Anyone who used this crate should treat any published, transmitted, logged, or persisted
  `ThresholdSigPublicKey` as full disclosure of the signing key and of every party's share**, and
  re-evaluate as unauthenticated any decision made on its output. Signatures it produced cannot be
  validated retroactively. Versions **0.0.6, 0.0.7, 0.0.8 and 0.0.9** remain installable from
  crates.io and npm until they are yanked — note that 0.0.9 is the version a fresh `cargo add` or
  `npm i` resolves to, so a reader who checks a lockfile against a "0.0.6–0.0.8" range will wrongly
  conclude they are unaffected.

### Fixed

- **`lib-q-fn-dsa` — portable key generation never terminated for degree n ≥ 8.** One arm of the
  `poly_sub_scaled` n=2 negacyclic-product unroll computed the wrong result, so the portable keygen
  path livelocked on every non-x86 target (aarch64, armv7, wasm32) — broken since the crate's first
  import, and invisible on the AVX2 CI runners that never exercise the portable path. Added a
  regression test asserting all four `logn <= 3` unrolled arms are bit-identical to the general
  loop, un-ignored the two keygen tests that had been masking this, and added a `fn-dsa-no-avx2` CI
  job that runs the portable path on every PR.
- **`lib-q-fn-dsa`:** `shake256x4` was a fully-wired Cargo feature that could not actually be built
  per-crate — the feature was not forwarded to `lib-q-fn-dsa-comm`, so enabling it standalone
  failed to compile.
- **CI (coverage gate):** the PR coverage gate was scoring `lib-q-fn-dsa` from 6 of 33 tests
  (42.86%) instead of the true 80.12%, due to a stale test-name filter. Removed the filter,
  tightened `coverage-skip` substring matching, and added a coverage-honesty guard
  (`scripts/ci-guard-coverage-honesty.sh`) so a filter like this fails CI instead of silently
  under-reporting.

### Added

- **`lib-q-sig` / `lib-q-slh-dsa`:** SLH-DSA (FIPS 205) gains signing-context support —
  `sign_with_randomness_and_context` / `verify_with_context`, `SLH_DSA_CONTEXT_MAX_LEN` (255) —
  and the WASM bindings now thread the ML-DSA (FIPS 204) signing context through instead of
  hardcoding an empty one, so a domain-separated signature produced under an application-specific context is
  verifiable from a browser. Both algorithms reject an over-long
  context as a hard error rather than truncating it silently. Context-free entry points are
  unchanged — they delegate with `&[]` and are byte-identical to the prior output, KAT-pinned.

### Changed

- **Workspace:** Version **0.0.9 → 0.0.10**; all intra-workspace path dependency pins repinned to
  **0.0.10**.
- **`lib-q-blind-token` (PROVISIONAL, not audited):** Module-SIS core-SVP raised over the 128-bit
  quantum floor — modulus q ≈2^48 → ≈2^51 (BKZ blocksize 450 → 491; quantum soundness 119 → 130
  bit, classical 131 → 143 bit), cost model cross-checked against `lattice-estimator`. Small-width
  secret-bearing Gaussian samplers made isochronous (constant-time reverse-CDT + branchless
  BerExp), a secret-dependent branch in gadget-coset reconstruction closed, and the remaining
  f64/FFT timing caveat certified via a numeric-range argument. Wire format bumped profile 1 → 2
  (incompatible; downgrade-guarded), KAT v1 → v2. Still RED / research-grade, not a completed
  side-channel audit.
- **Dev/test profile:** `opt-level = 2` for all external dependencies and 49 math-heavy workspace
  crates (the hash stack, algorithm cores, lattice/threshold/proof crates, STARK+plonky proving
  stacks), so `cargo test --workspace` finishes in practical time locally; `debug-assertions` and
  `overflow-checks` stay on.
- **Toolchain:** pinned to `nightly-2026-07-24` (previously a floating `nightly`, which could
  reformat or re-lint otherwise-untouched files under CI without warning). Bumping the pin is now
  a deliberate, self-contained PR.
- **`lib-q-tweak-aead`:** the `simd-avx2` keystream compiled on every PR but was executed by
  nothing — no workflow enabled the feature and CI's `cargo test --all-features` pass was gated
  off. Added a differential test against the portable path and byte-pinned KATs reaching past the
  batched loop's 256-block counter boundary; wired the crate into `ci.yml` with and without
  `simd-avx2`.
- **`lib-q-fn-dsa`:** `flr_emu.rs`, the software binary64 backend shipped to wasm32/armv7, was
  executed by no test anywhere. Added a bit-exact differential against the native backend (which
  it passed) and a CI job that runs it.
- **`lib-q-k12`:** constant-time tests now compare timings at equal customization-string length
  (a prior version compared across lengths, which is not a meaningful constant-time property) and
  take the minimum of repeated measurements rather than one sample — tightening, not relaxing, the
  existing tolerance bands.
- **CI:** `cargo-tarpaulin` installed from a prebuilt binary instead of built from source (saved
  ~3 min/job); PR coverage cap raised 45 → 60 min. Whole-workspace **debug** test rows no longer
  re-run the slow lattice keygen/proof crates already covered by their own release-ci rows (their
  release-mode coverage is unchanged). A local tool configuration file was untracked from
  the public repo.
- **Dependencies:** serde 1.0.228 → 1.0.229, serde_json 1.0.150 → 1.0.151; thiserror 2.0.18 →
  2.0.19; portable-atomic 1.13.1 → 1.14.0; aes 0.9.1 → 0.9.2; `actions/setup-node` 5 → 7.

- **CD (`.github/workflows/cd.yml`):** `lib-q-threshold-sig` removed from the crates.io
  `publish-rust-tier-4b-new-primitives` matrix and from the npm `publish-wasm-packages` matrix.
  `scripts/publish-npm-ordered.sh` no longer lists it. The crate's `Cargo.toml` now sets
  `publish = false`, so `cargo publish` refuses it even if run manually. It remains a workspace
  member — compiled, tested (`cargo test`, wasm32 checks, wasm-bindgen smoke tests), and lint-gated
  in CI — but ships to neither crates.io nor npm.
- **CI (`.github/workflows/ci.yml`):** removed from the `publish-readiness` dry-run matrix (there is
  nothing to ready a withdrawn, `publish = false` crate for). Left in place everywhere the
  withdrawal itself is being verified: the `test-matrix`, `wasm-validation`, and
  `wasm-bindgen-smoke` rows.

### Known limitations of this release

Recorded because each of these is a gap someone could reasonably mistake for coverage. None is a
known defect; all are things this release did **not** verify.

- **`lib-q-stark-monty31`'s AVX-512 backend has never been executed.** Its portable-vs-packed
  equivalence test exists and compiles, but no machine available to this project has AVX-512F, so
  the test has not run on any hardware. The AVX2 and NEON siblings *are* executed (natively and
  under QEMU respectively), and the AVX2 one caught a real sign-inversion bug in `neg()` during
  this cycle — which is precisely why the untested third copy is called out rather than assumed
  correct by symmetry. Treat `+avx512f` builds of that crate as unverified.
- **The HQC Reed-Solomon constant-time gate proves branch-freeness, not table-freeness.** The
  committed dudect test (`|t| < 15` at n=8000) reliably catches control-flow leaks — it was
  observed failing at `|t| = 28–194` against the pre-fix code. It would *not* catch a decoder that
  removed the early return while retaining secret-indexed GF lookup tables, because that residual
  cache signal is sub-nanosecond and both input classes execute identical operation counts. The
  current implementation is table-free by construction and by review; the gate is what guards
  against regression, and it is weaker than its green result suggests.
- **The release pipeline (`cd.yml`) does not execute aarch64 code.** `ci.yml` gained a job that
  genuinely runs aarch64 under QEMU — the absence of one is why four aarch64 defects shipped
  previously. The tag-time pipeline has no equivalent, so publishing does not independently
  re-verify the NEON paths.
- **Line coverage is below the documented 70% policy floor for two measured crates.** Test *counts*
  moved substantially this cycle — three crates went from zero declared tests to 63, 24 and 25 —
  but a count is not coverage, so it was measured (cargo-tarpaulin, LLVM engine, Windows host;
  CI's Linux figures will differ slightly):

  | crate | measured | policy floor | |
  |---|---|---|---|
  | `lib-q-stark-rayon` | 84.44% (38/45) | 70% | pass |
  | `lib-q-zkp` | 71.54% (3046/4258) | 65% | pass |
  | `lib-q-stark-commit` | 71.07% (140/197) | 70% | pass, by 1.07 points |
  | `lib-q-ml-dsa` | 68.67% (2558/3725) | 60% | pass |
  | `lib-q-stark-commit` (after) | 83.50% (172/206) | 70% | pass |
  | `lib-q-stark-monty31` (after) | 77.32% (600/776) | 70% | pass |
  | `lib-q-hqc` (after) | 70.71% (1412/1997) | 70% | pass |

  All three now clear the floor, by two different routes, and the distinction matters:

  **Scoping** (`lib-q-stark-monty31`, 30.65% → 77.32%). 1244 of its 2052 measured lines are the
  `x86_64_avx2/`, `x86_64_avx512/` and `aarch64_neon/` trees, gated on `target_feature` in
  `src/lib.rs` — a default build never compiles them, so they were inflating the denominator with
  code the runner cannot execute. Excluded, with the same justification and precedent as the
  existing `lib-q-keccak` and `lib-q-ml-dsa` entries. `no_packing/` stays measured: it *is*
  compiled. No tests were added and none were needed.

  **Real tests** (`lib-q-hqc` 51.00% → 70.71%, `lib-q-stark-commit` 70.87% → 83.50%). hqc gained
  55 tests; `error.rs` went from 0/73, covered by driving the code paths that *produce* each error
  rather than by constructing variants. stark-commit's `pcs.rs` went 0/20 → 20/20 after
  investigation showed it was a genuine gap, not a tooling artifact: `TrivialPcs` left five
  optional `Pcs` trait defaults un-overridden and no test called through them. Six of those default
  bodies are now mutation-verified.

  hqc's exclusion set is deliberately narrower than first proposed. `src/simd/avx2/` is gated on
  `#[cfg(target_arch = "x86_64")]`, **not** on the `simd-avx2` feature, so on any x86_64 build —
  including CI — those files are compiled and belong in the denominator. Only the two whose bodies
  carry `#[target_feature(enable = "avx2", enable = "pclmulqdq")]` are excluded, plus the genuinely
  feature-gated `wasm.rs`.

  One caveat on how to read hqc's figure: five of the added tests cover the AVX2 *dispatch* arms in
  the default (no `simd-avx2`) configuration, where those functions delegate to the portable
  implementation. They cover compiled, reachable code and their negative controls were observed
  failing, but they do not exercise SIMD instructions. Do not read 70.71% as "the AVX2 path is
  tested". A related naming problem this surfaced is tracked separately.

  Coverage still gates nothing on the release path: `cd.yml` runs no coverage step and
  `coverage.yml` does not sweep the `lib-q-stark-*` crates. These numbers are recorded because they
  had never been measured before.
- **Docs:** `README.md`, `docs/npm-coverage.md`, `docs/npm-packages.md`, and `docs/npm-wasm-api.md`
  no longer describe `lib-q-threshold-sig` / `@lib-q/threshold-sig` as a usable package; npm package
  counts updated accordingly (30 → 29 total, 29 → 28 wasm-pack bundles).

## 0.0.8

### Added

- **`lib-q-transcript`:** Shared CFRG sigma / Fiat–Shamir duplex-transcript discipline for lib-Q ZK proofs, with two instantiations — **K12** (out-of-circuit) and **Poseidon-256** (in-circuit, behind the optional `poseidon` feature). `no_std` + `alloc` capable; bare-metal builds via `--no-default-features --features alloc[,poseidon]`. **STATUS: RED — experimental / research, not proven sound, not audited, not production-ready; pending human sign-off on the construction + labels.**
- **`lib-q-mve`:** Multi-recipient verifiable encryption ("verifiable rekey"). A producer distributes a fresh group key `K` to many recipients (each wrapped under that recipient's ML-KEM update key) with a **single** proof that every recipient receives the **same** `K`, checkable by an untrusted relay **without** the relay learning `K` (insider-robustness / anti-split). **STATUS: RED — experimental / research, not proven sound, not audited, not production-ready; pending human cryptographer sign-off.**
- **`lib-q-stark-baby-bear`:** The BabyBear prime field `F_p` (`p = 2^31 - 2^27 + 1`), implemented as a `lib-q-stark-monty31` instance; the base field for the Arm B membership STARK.
- **`lib-q-zkp` — unlinkable set-membership proof** (Fiat–Shamir domain `libq.zkfri.membership.v0`), in two arms:
  - **Arm A:** value field `Complex<Mersenne31> = GF(p^2)`, FRI challenge field a degree-3 extension `GF(p^6)` (~186 bits). Reaches **128-bit post-quantum** *only at the PCS/commitment layer* (binding on the SHAKE256 Merkle commitment); the Poseidon-over-`GF(p^2)` round-count soundness obligation (O1) is **still unverified**, so this is not a complete soundness proof.
  - **Arm B:** BabyBear base field + Poseidon2, with a **quintic `F_{p^5}` challenge field** (≈155 bits). Reaches **128-bit post-quantum** *at the PCS/commitment layer* (binding on the SHAKE256 Merkle commitment; conjectured and provable-Johnson query bounds both clear 128) — upgraded from the original degree-4 config, which capped at ~116-bit conjectured / ~99-bit provable. The AIR/Poseidon2 round-count soundness obligations (O1/O4) remain **unverified**, so this is not a complete soundness proof.
  - **STATUS for BOTH arms: RED / NOT signed off** — pending human cryptographer review (membership freeze gate). Not peer-reviewed: an IACR ePrint submission was desk-rejected; a self-published preprint + open-source reproduction artifact accompany it for review.

### Changed

- **Workspace:** Version **0.0.7 → 0.0.8**; all intra-workspace path dependency pins repinned to **0.0.8**.
- **CD (`.github/workflows/cd.yml`):** Publish pipeline gains `lib-q-stark-baby-bear` at **tier 10**, and `lib-q-mve` + `lib-q-transcript` at a new **tier 16b** (after `lib-q-zkp` tier 16, before the `lib-q` umbrella tier 17). The three new crates are **crates.io-only** (no npm / wasm packages).
- **CI:** `lib-q-blind-token` is crates.io-only (`crate-type = ["rlib"]`, no wasm-pack bindings) and is now **exempt from the tier-4b npm-parity guard** (`scripts/ci-guard-new-crates-and-npm.sh`).
- **Workspace:** Workspace-wide `no_std` / `wasm32` / SIMD (AVX2 / NEON / AVX-512) cross-compile hardening.

## 0.0.7

### Added

- **`lib-q-saturnin` — Saturnin update ("An Update on Saturnin"):** new **Saturnin-QCB** one-pass AEAD (`qcb` feature, default) built on a reusable Saturnin tweakable block cipher `SaturninTbc` (`Saturnin16^d_{K⊕T}`); message blocks use domain 9, the tag domain 10, AD domain 11. Also adds the **shorter-nonce tweak** for Saturnin-Short (`SaturninShortAead::with_nonce_len`, max plaintext `31 - nonce_len`). QCB is a spec-faithful interpretation pinned to derived self-consistency vectors — no official designer KATs exist; see `lib-q-saturnin/SECURITY.md`.
- **npm WASM packages for tier-4b primitives** (parity with crates.io 0.0.6): `@lib-q/mac`, `@lib-q/blind-pcs`, `@lib-q/double-kem`, `@lib-q/fhe`, `@lib-q/threshold-kem`, `@lib-q/threshold-sig` — each with `wasm` feature, `src/wasm.rs`, wasm-bindgen smoke tests, CI wasm-build/bindgen-test matrix entries, and CD `publish-wasm-packages` rows.
- **`@lib-q/types`:** TypeScript interfaces for MAC, double-KEM, FHE, and threshold KEM/sig wire shapes.
- **`lib-q-duplex-aead`:** Wire format v0 frozen — 32-byte key, 16-byte nonce, 32-byte tag, Keccak-f[1600] duplex-sponge. KAT fixtures in `tests/kat.rs` and `examples/dump_duplex_kat.rs`. Crypto integration: `aead_id = 2` via the `duplex-sponge` feature.
- **`lib-q-rocca-s`:** Rocca-S AEAD (IETF draft-nakano-rocca-s) — 256-bit key, 128-bit nonce, 256-bit authentication tag, AES-accelerated. Wired into `lib-q-aead` as `rocca-s` feature and into `@lib-q/aead` npm package. Published at crates.io tier-1 (before `lib-q-aead` in CD order).
- **`lib-q-ml-kem`:** `hardened` feature enables Boolean masked decapsulation, shuffled NTT, `subtle` constant-time comparisons. Dudect smoke test: `tests/hardened_dudect_smoke.rs`.
- **`lib-q-ml-dsa`:** `hardened` feature enables masked signing path. Dudect smoke test: `tests/hardened_dudect_smoke.rs` (requires `dudect-smoke-tests`).
- **Attestation:** `docs/hardened-attestation.md` documents hardening scope, CI evidence requirements, and the hardened-attestation contract.

### Changed

- **Workspace:** Version **0.0.7**; npm package count **22 → 28**.
- **CI:** `scripts/ci-guard-new-crates-and-npm.sh` now requires every `publish-rust-tier-4b-new-primitives` crate to appear in `publish-wasm-packages`.
- **Docs:** `docs/npm-packages.md`, `docs/npm-coverage.md`, `docs/npm-wasm-api.md` updated for the six new packages and Rocca-S.
- **`lib-q-romulus`:** bump `aead` 0.5 → 0.6.
- **Workspace:** bump `itertools` 0.14 → 0.15.

## 0.0.6

### Added

- **`lib-q-threshold-kem`:** Provisional threshold KEM (`ThresholdKemProfileV1`) — ML-KEM-768 group encapsulation, byte-wise Shamir shares over GF(256), `threshold_kem_wire_v1` wire format, exportable KAT fixtures, CI byte-budget gates, and wire round-trip tests.
- **`lib-q-threshold-sig`:** Provisional threshold signature (`ThresholdSigProfileV1`) — POP wire format, identify-abort fuzz targets, KAT vectors, budget gates, and wire decode fuzzing.
- **`lib-q-double-kem`:** Provisional double-KEM composition crate with profile wiring and README.
- **`lib-q-fhe`:** Provisional FHE core extracted to `fhe.rs` with profile scaffolding.
- **`lib-q-blind-pcs`:** Provisional blind polynomial commitment core with KAT manifest.
- **`lib-q-zkp`:** Recovery-policy STARK proofs — `RecoveryPolicyAir` (v0) and hybrid v1 (`RecoveryPolicyHybridAir`), wire encodings `recovery_zk_proof_v0` / `recovery_zk_proof_v1`, exportable KAT fixtures under `tests/vectors/recovery-policy-v0/` and `recovery-policy-v1/`, byte-budget documentation, and recovery ZK wire decode fuzz target.

### Changed

- **Workspace:** All crates and path dependency pins aligned to **0.0.6** (shared `[workspace.package]` version).
- **`lib-q-slh-dsa`:** `typenum` bumped to **1.20.1** (Dependabot).

## 0.0.5

### Added

- **`lib-q-lattice-zkp`:** Wire v0 — frozen `LatticeZkpProfileV0`, `lattice_zkp_wire_v0` canonical encodings, exportable KAT fixtures under `tests/vectors/`, CI byte-budget tests, and wire decode fuzz targets.
- **`lib-q-lattice-zkp`:** Constant-time prover hardening (`hardened` feature): shared `lib-q-ring` CT primitives, first-order `MaskedWitness` masking, fixed-iteration rejection with CT first-accept selection, amortise canonicalization, dudect-style CI smokes.
- **`lib-q-sca-test`:** Side-channel self-certification harness — `report` (`EvaluationReport`/`SelfCertReport`, JSON schema `libq.sca.self-cert.v1` + Markdown), `self_cert` fixed-vs-random TVLA battery over the hardened ML-KEM, ML-DSA, and lattice-ZKP paths with an evidence-package writer, and `ingest` for feeding externally acquired power/EM/cycle traces through the same Welch gate.
- **`lib-q-hqc`:** Authoritative KAT tree `kats/official/` with `PROVENANCE.md` (SHA-256 pins); NIST KEM KAT driver `tests/nist_kem_kat.rs` — byte-exact `pk`/`ct`/`ss`/`sk` (NIST wire layout) for HQC-128/192/256.
- **`lib-q-hqc`:** `HqcKemSecretKey::to_nist_bytes()` / `from_nist_bytes()` for NIST `dk_pke ‖ sigma ‖ ek_pke` interop.
- **`lib-q-hqc`:** `hardened` feature — `subtle` constant-time implicit-rejection in decapsulation; `tests/hardened_dudect_smoke.rs`.
- **`lib-q-sca-test`:** `hqc-hardened` builds `lib-q-hqc` with `hardened` — nine wall-clock TVLA targets with CI smoke tests.

### Fixed

- **`lib-q-hqc`:** Closed audit findings F1 (randomized decapsulation reliability) and F2 (Reed–Muller message-length). Both were stale: ~62,000 random-key round-trips across HQC-128/192/256 on portable and AVX2 paths show zero decapsulation mismatches, and the Reed–Muller decoder round-trips the full N1-byte block. Restored real assertions — un-ignored the `pke_roundtrip_basic.rs` tests, made `test_pke_integration` assert message equality over distinct keypairs, added `test_kem_roundtrip_varied_keys_all_params`, and tightened the Reed–Muller error-correction test to the full 46-byte block. Removed the misleading "rare PKE decode mismatches" comments.
- **`lib-q-hqc`:** Official KAT alignment — gate on `kats/official/` only; removed legacy `kats/ref/`, `kats/x86_64/`, and `kats/archive/` trees.

### Changed

- **Workspace:** All crates and path dependency pins aligned to **0.0.5** (shared `[workspace.package]` version).
- **Workspace:** Removed workspace `rand_chacha` and `rand_xoshiro` dependencies; test-only deterministic RNG call sites now use `lib-q-random` KT128 helpers (`new_deterministic_rng`, `new_deterministic_rng_from_u64`, `new_deterministic_rng_no_std`). Regenerated `lib-q-lattice-zkp` wire v0 KAT hex fixtures under `tests/vectors/`.
- **`lib-q-lattice-zkp`:** Wire v0 privacy revision — QROM committed-first-message Fiat–Shamir (`fs_w_digest`), hidden PVTN Merkle index + clearance on wire, issuer-keyed blind issuance (`IssuerCommitmentParams`, `issuer_params_digest` on kind `0x08`). PVTN KAT **2558 B** (budget 4096 B).
- **`lib-q-ring`:** Branch-free `Poly::infinity_norm`; `normalize_mod_q_assign` and `scalar_mul_by_u32_mod_q` for shared ML-DSA / lattice-ZKP hardened paths.

### Documentation

- `lib-q-lattice-zkp/DESIGN.md`, `README.md`, and `BLIND_ISSUANCE.md` document wire v0 limits, QROM FS, issuer-keyed blind issuance, PVTN privacy, and KAT regeneration.
- `docs/sca-self-certification.md` defines the ISO/IEC 17825 / FIPS 140-3-aligned self-certification process, gates, and evidence package; `docs/higher-order-masking-milestone.md` scopes the planned higher-order masking work. `docs/hardened-attestation.md` and `lib-q-lattice-zkp/DESIGN.md` reference both.
- **`lib-q-hqc`:** Rewrote `README.md`, `SECURITY.md`, and `tests/README.md` to remove false production-ready / "100% failure rate" claims; reconciled object sizes to `lib-q-types::hqc`; corrected the HQC-128 `N2` parameter (384, not 640); `docs/audit-package/README.md` records F1–F4 with boundaries; crate remains not production-ready.
- **`docs/sca-self-certification.md`:** Added nine `lib-q-hqc` targets to the self-certification table.

## 0.0.4

### Changed

- **Workspace:** All crates and path dependency pins aligned to **0.0.4** (shared `[workspace.package]` version).
- **`lib-q-random`:** Deterministic RNG expansion uses **KT128** (domain `libQ-DET-RNG-v1`) with SplitMix64 for `*_from_u64` seeds; ChaCha20 removed. Optional `deterministic-saturnin` feature for Saturnin CTR test streams. Golden vectors in `lib-q-random/tests/data/kt128_det_rng_v1.json`.
- **`lib-q-hpke`:** Test RNG and auth encap tests use `lib-q-random` KT128 expander; `rand_chacha` dependency removed.

### Documentation

- `docs/security.md` and `lib-q-random` README/CHANGELOG describe KT128 deterministic paths and migration from ChaCha20 output.

## 0.0.2

### Added

- **AEAD Layer B (semantic decrypt):** `lib-q-core` exposes `DecryptSemanticOutcome` and `AeadDecryptSemantic::decrypt_semantic` (see `docs/adr/003-aead-decrypt-layers.md`). Implementations ship on `lib-q-saturnin` full AEAD and Saturnin-Short; `lib-q-hpke` exposes `SaturninAeadImpl::decrypt_semantic` with `open` implemented as a thin wrapper for consistent auth failure mapping.
- **HPKE interoperability:** `lib_q_hpke::interop` adds `HpkeInteropProfile`, `HpkeCapabilities`, and `negotiate_hpke_capabilities` for deterministic PQ suite/mode/PSK-wire intersection. `HpkeContext`, `HpkeSenderContext`, and `HpkeReceiverContext` hold `Arc<dyn HpkeCryptoProvider + Send + Sync>` so encapsulation, KDF, AEAD, and exporter paths share one injectable backend (`with_hpke_crypto`, `set_hpke_crypto`); default RNG for setup/seal uses OS-backed entropy when `secure-rng` is enabled. Auth modes verify sender secret/public key consistency before encapsulation. Workspace docs describe `RfcStrictPq` vs `LibQExtensions` profiles; frozen JSON fixtures live under `lib-q-hpke/tests/fixtures/`. WASM sender/receiver deserialization attaches the same default `PostQuantumProvider` backend as native `HpkeContext::new`.

### Changed

- **HPKE API:** `hpke_core::{setup_sender, setup_receiver, setup_sender_with_mode, setup_receiver_with_mode, open, open_with_mode}` take a trailing `Arc<dyn HpkeCryptoProvider + Send + Sync>` aligned with the session object’s backend. Callers of these low-level functions should pass the same `Arc` used for `&dyn HpkeCryptoProvider` operations (or `clone()` of it).

### Unchanged

- **Layer A:** `Aead::decrypt`, `AeadOperations`, and HPKE provider `open`/`seal` remain `Result`-first; no breaking change to existing decrypt call sites.

### Fixed

- **HPKE Saturnin:** `alloc` without `std` builds import `alloc::string::ToString` where `.to_string()` is used on `&str` in the Saturnin `open` error path.

### Documentation

- Saturnin module docs describe the full-AEAD decrypt schedule (tag binding + constant-time compare, full CTR, then outcome). `lib-q-core` README summarizes layers and migration.
- Workspace **HPKE interoperability** docs (`docs/interoperability.md`, `docs/hpke-architecture.md`, `docs/api-design.md`) and `lib-q-hpke/docs/*` describe `RfcStrictPq` vs `LibQExtensions`, the injected HPKE crypto backend, RNG defaults, and fixture layout under `lib-q-hpke/tests/fixtures/`.
