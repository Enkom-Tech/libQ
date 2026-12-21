# libq.anon: post-quantum anonymous credentials, blind issuance, rate-limited tokens, proof of personhood

**Status: RED.** Hash-only construction over libQ's STARK stack. Independent review of the S1/S2
constraint systems found them sound (no missing constraint); the privacy, API and parameter
findings of that review are fixed in this module except the items in section 9. Nothing here has had
an external cryptographic audit. Module: `lib_q_zkp::anon` (feature `anon`). AIRs: `air/anon_hash_v1.rs`,
`air/anon_v1_*.rs`, `air/narrow_credential_v1.rs`, `air/narrow_membership_v1.rs`,
`air/rate_limited_token_baby_bear.rs`, `air/issuance_request_baby_bear.rs`
(see `anon-cred-v1-airs.md` for the AIR layouts). Register: **MEASURED** = run on this host, command
given; **COMPUTED** = recomputed by `anon::params::security_bits` from the live constants;
**INFERRED** = reasoning, not run.

## 1. What a verifier learns

| Proof | Public to the verifier | Hidden |
|---|---|---|
| Credential presentation | nullifier `N`, the predicates the verifier itself asked for (slots 0/1), root (signed), context, signal | `t`, the leaf, its index, all attributes (except what an `Equals` predicate discloses), slots 2/3 |
| Proof of personhood | nullifier `N`, root (signed), context, signal | `t`, the member, its index |
| Token spend | nullifier `N`, root (signed), scope, budget `k`, signal | `t`, the member, the counter `j` |
| Blind-issuance request | the leaf `L`, the issuer's policy bounds, signal | `t`, all attributes |

The verifier supplies root, issuer id, context/scope, predicates, budget and signal from its own
policy and from the payload it received. The wire carries only the nullifier (or leaf) and the proof.

## 2. Statements (all over Poseidon2-BabyBear, 9-cell digests)

Hashes are the fixed-length, role-tagged hashes of `air/anon_hash_v1.rs`: the role number and the
input length sit in the sponge capacity, so inputs of different length or role cannot collide by
padding (review finding F5). Roles: 1 commitment, 2 credential leaf, 3 credential nullifier,
4 membership nullifier, 5 token nullifier, 6 Merkle node. `t` is **9 cells (278 bits)**; `issuer`
is 6 cells (185 bits; a key-grinding issuer needs about 2^92.7 Grover work, and no higher PQ level is claimed, to collide two issuers'
cells) derived from the 32-byte issuer id (`cSHAKE256`, `libq.anon.v1.issuer`).

* `C = H1(dom_commit ‖ issuer ‖ t)` (holder commitment, issuer-bound)
* `L = H2(dom_leaf ‖ C ‖ attrs[4])` (credential leaf)
* Credential: `L` in the tree with signed root; `N = H3(dom_null ‖ issuer ‖ t ‖ ctx)`;
  `lo0 <= attrs[0] <= hi0`, `lo1 <= attrs[1] <= hi1` (29-bit decompositions, bounds `< 2^29`).
* Membership: `C` in the registry tree; `N = H4(dom_member ‖ issuer ‖ t ‖ ctx)`.
* Token: `L` in the issuer tree; `N = H5(dom_token ‖ issuer ‖ t ‖ scope ‖ j)`, `0 <= j < k`,
  `1 <= k <= 2^16`, exact 29-bit decomposition of `j` and `k-1-j` (no field wrap).
* Issuance request: `L = H2(dom_leaf ‖ H1(dom_commit ‖ issuer ‖ t) ‖ attrs)` with the same
  predicates on `attrs[0..2]`.
* `signal` (8 cells, `cSHAKE256` of the payload) enters no constraint; it is absorbed into the
  Fiat-Shamir transcript with the other public values before the first challenge
  (`lib-q-stark` prover line 308, verifier line 417), which is what binds a proof to its payload.

Attribute slots: 0 = application attribute (range-checkable), 1 = expiry epoch (range-checkable;
`AtLeast(now)` proves "not expired" without revealing it), 2 and 3 = free, committed, never
revealed. The issuer enforces `slot0, slot1 < 2^29` at issuance (a completeness rule, R1 of the S2
doc). Selective disclosure of slot 0 or 1 is `Predicate::Equals(v)`. Slots 2 and 3 cannot be
disclosed or range-checked: generalising needs a new AIR.

### Signal binding (S2 risk R2, closed)

The verifier recomputes the Fiat-Shamir challenge from the public values it holds, so a different
signal yields different challenges and the FRI/DEEP checks fail. Tests:
`wrong_root_ctx_signal_and_predicates_are_rejected` (credential),
`unique_round_trip_and_negatives` (personhood), `spend_budget_scope_epoch_and_replay` (tokens),
`blind_issuance_then_presentation` (issuance, wrong signal).
Residual: this relies on simulation-extractability of the Fiat-Shamir compiled STARK for the
extended statement, not just soundness (INFERRED; part of the open review items).

## 3. Issuance model and signed roots

* `Issuer` keeps a Merkle tree (`anon::tree`, depth 1..=32, `2^depth` slots, node hash role 6,
  unused/revoked leaf = all-zero digest) and publishes the root.
* `IssuerKey` signs `(issuer_id, purpose, epoch, root)` with **ML-DSA-65** (FIPS 204), outside the
  circuit. To-be-signed bytes: `"libq.anon.v0.root" ‖ issuer_id ‖ purpose ‖ epoch(u64 LE) ‖ depth ‖
  root`, ML-DSA context string `libq.anon.v0.signed-root`. `issuer_id` is `cSHAKE256(pk)`, so a wrong
  key fails on the id. The **purpose** (`Credential`, `BlindCredential`, `Token`, `Registry`) says what
  the tree contains and every verifier requires its own: a registry root cannot be replayed as a
  credential or token root even if one key signs both (a registrant could otherwise enrol a forged
  leaf as its "commitment"). One key per purpose is still recommended.
* `verify_*` take a `SignedRoot`, the issuer public key and a `Freshness { now_epoch, max_age }`
  and accept iff the signature verifies and `epoch <= now_epoch <= epoch + max_age`. The issuer id
  of the signed root is bound into the proof (it is a public input of every statement), so a leaf
  of issuer B presented under issuer A's root fails.
* **Revocation** = the issuer publishes a new signed root without the leaf. Holders fetch fresh
  paths (`Issuer::auth_path`). Old presentations stop verifying against the new root; verifiers must
  only accept current roots (set `max_age` accordingly).
* **Blind issuance:** `request_issuance` proves `L` well formed with the policy on hidden slots 0/1;
  `issue_blind` inserts `L` without learning the attributes. The issuer binds the request to a
  session through the signal (a fresh issuer challenge); each `(session, leaf)` must be accepted once.
  Slots 2/3 are not constrained by the policy. Blind-issued attributes are **holder-chosen within the
  policy**, so blind leaves live in a separate tree (`Issuer::new_blind`, `Purpose::BlindCredential`;
  attested `issue` is refused there and `insert_leaf` is refused in attested trees) and verifiers pick
  which kind they accept. The issuance policy API requires an **upper bound on the expiry** (slot 1);
  a policy without one is refused on both the holder and the issuer side, since the credential would
  never expire.
* **Issuer hiding (not implemented):** a verifier learns the issuer id from the signed root. A root-of-roots
  over an approved issuer set would let a holder prove "my issuer's root is a leaf of the approved
  set" in the same STARK, at the cost of one more Merkle path and the issuer id becoming a witness;
  not built, and not claimed.

## 4. Applications

* **Credentials:** `present` / `verify_presentation`. One nullifier per holder per context and issuer.
* **Proof of personhood:** `PersonRegistry` (tree of `C`), `prove_unique`, `verify_unique`,
  `NullifierStore` + `InMemoryNullifierStore`, `accept_unique` (verify, then insert; a failing proof
  never burns a nullifier). Uniqueness of the person behind a commitment is **administrative**: the
  registrar must enrol one commitment per human; the proof shows only "some enrolled commitment".
* **Rate-limited tokens:** `TokenIssuer`, `TokenWallet`, `spend`, `verify_spend`, `accept_spend`.
  The scope is `scope_context(label, epoch)`; **the verifier derives it from its own label and
  clock** (`freshness.now_epoch`), never from the prover. A holder owns `k` nullifiers per scope; a
  verifier-side store per `(scope, epoch)` is **required**. Duplicates are only detected and linked
  to each other; there is no identity tag revealing a double spender (no CHL-style tag in v1).
  Expiry is not checked in tokens (the token AIR has no predicate): the issuer revokes by new root.

## 5. Privacy properties and their preconditions

| Property | Holds when | Does not hold / caveat |
|---|---|---|
| Presentation anonymity | the anonymity set (live leaves of the root, per issuer, per epoch) is large; proofs are produced with fresh OS entropy (`prover_config` draws both mask seeds internally); the hiding row condition holds (`require_hiding_rows`) | the set is partitioned by issuer and by root epoch (RFC 9576 section 6): a presentation reveals which issuer and which published root; small epoch sets shrink anonymity |
| Unlinkability across contexts | contexts differ (nullifier is a PRF of `t` and `ctx`; 278-bit `t`); issuers differ (issuer id is in `C` and `N`) | same holder, same context, same issuer: same nullifier (intended). Predicate values revealed by `Equals` link across presentations |
| Unlinkability to the issuer | blind issuance used (issuer sees `L` only); structural test checks two presentations share only the version header | with `issue` the issuer knows attributes and `C`; timing/network metadata out of scope |
| Replay / double use | verifier keeps a `NullifierStore` per context (per scope and epoch for tokens) and verifies before insert | a store that is not persistent or shared between verifier replicas does not enforce anything |
| Payload binding | verifier recomputes `signal` from the payload it received | a verifier that accepts the signal from the prover has no binding |
| Revocation | verifiers accept only fresh signed roots | an accepted root stays valid until `max_age` elapses |

Not provided: **device binding** (a stolen `t` is a stolen credential), issuer hiding, post-compromise
security, a ZK simulator proof for the hiding PCS composed with these AIRs (open obligation O4),
protection against timing side channels in trace generation beyond zeroizing `t` (`Holder` keeps `t`
in a `Zeroizing` buffer; the witness types of the v1 AIRs overwrite `t`, attributes and path on
drop, best effort; copies in the generated trace and on the stack are not scrubbed).

## 6. Parameters and computed security

Pinned in `anon::params` (the verifier builds the config itself; callers never pass FRI parameters):
FRI `log_blowup = 4`, `num_queries = 96`, `proof_of_work_bits = 20`, `log_final_poly_len = 0`;
challenge field `BabyBear^8` (247.3 bits); commitments and transcript: SHAKE256 (256-bit);
hiding PCS (salted Merkle leaves, 4 random FRI codewords); Poseidon2 width 16, `R_F = 8`, `R_P = 13`,
S-box `x^7`, sponge rate 7 / capacity 9 (`POSEIDON2` constant). The Fiat-Shamir transcript starts with
`"libq.anon.v0.fs" ‖ statement ‖ depth ‖ log_blowup ‖ queries ‖ pow ‖ ext_degree`, so a proof is
bound to its statement kind, tree depth and parameter set (the tag seeds the challenger of the
config both sides build themselves, so it needs no AIR constant and nothing is read from the wire;
test `proofs_are_bound_to_statement_depth_and_parameter_tag`: a proof fails under a verifier pinned to
another statement kind or depth). The verifier pins
`degree_bits = log2(trace_height(depth)) + 1`.

COMPUTED by `security_bits(degree_bits, l)` with `l` = opened evaluations counted from the proof
(`opened_count`), formulas of `tools/fri_soundness.py` (BCIKS20 Thm 8.3 / Lemma 8.2 with `m = 3`,
BCGM Lemma 9.3, DEEP-ALI), reproduced against that tool's Arm B row in `params::tests`:

| Statement, depth | degree_bits | l | eps_MCA | eps_C | DEEP-ALI | query term, proven, PQ (PoW halved) | overall (see model) |
|---|---|---|---|---|---|---|---|
| credential 3 | 10 | 326 | 193.8 | 201.6 | 230.3 | 180.7 | 128.0 |
| credential 10 | 11 | 326 | 191.8 | 199.6 | 229.3 | 180.7 | 128.0 |
| credential 20 | 12 | 326 | 189.8 | 197.6 | 228.3 | 180.7 | 128.0 |
| credential 32 | 13 | 326 | 187.8 | 195.6 | 227.3 | 180.7 | 128.0 |

(MEASURED rows: `cargo test -p lib-q-zkp --features anon --release --lib anon::tests_flows::measure -- --ignored --nocapture`.)
Because the verifier pins the domain, these use the actual domain `2^(degree_bits+4)`, not the
`2^27` worst case of the v0 calculator.

**Security model (read before quoting a number).** The 128 is the minimum of the terms above and the
hash terms (SHAKE256 collision 128, sponge-capacity collision `9 * 30.9 / 2 = 139.1`). It holds in
the model of `membership-arm-b-soundness-params.md`: Fiat-Shamir of a round-by-round sound IOP is
taken to lose nothing in the quantum random-oracle model, grinding is Grover-halved, and SHAKE256-256 counts as
NIST Category 2 (collision-bound 128 bits, BHT not counted). Under the proven quantum bound for Fiat-Shamir
(`q^2 * eps`, CMS19) the review estimates about 84 bits proven or about 108 conjectured; under BHT
SHAKE256 gives about 85 bits. A 128-bit post-quantum claim without these qualifications is **not
supported**; QROM-proven parameters would be about 2.3x larger (INHERITED from the survey).
`t` at 278 bits gives 139 bits against Grover (it was 92.7 with the 6-cell `t` of the v0 AIR; the v0
AIRs are untouched and unreachable from `anon`).
Poseidon2: the instance is the reference BabyBear width-16 set; **its round counts have not been
independently verified for this use** (open obligations O1/O4), and 128 is its design target,
which caps every hash-derived claim; Poseidon2 is **not on the ECCG agreed cryptographic mechanisms list
(EUDI ZKP_08)**.

## 7. Wire format v0 and vectors

```
"libq.anon.v0" (12) ‖ kind (1) ‖ digest (36) ‖ proof_len (u32 LE) ‖ postcard(proof)
```
`kind`: 1 presentation, 2 uniqueness, 3 spend, 4 issuance request; the digest is the nullifier (or
the leaf for kind 4). Decoding checks: tag, kind, exact length (no truncation, no trailing bytes), every
digest field element canonical (`< p`), proof length `<= 4 MiB`, that re-encoding the decoded proof
reproduces the received bytes, and that **every proof field element is `< p`** (the proof
deserializer accepts any `u32` and the re-encode check cannot see it, so a serde pass rejects limbs
`>= p`; tested with `p`, `p+1`, `u32::MAX`). `SignedRoot` is
`issuer_id(32) ‖ purpose(1) ‖ epoch(8) ‖ depth(1) ‖ root(36) ‖ signature(3309)` = 3387 bytes, exact length. The root
publication, context, predicates, signal and budget are never read from the wire.

KATs (`tests/vectors/anon-v0/`, registered in `kats-manifest.toml`, self-generated): a fixed-seed
presentation (nullifier, root, signed-root hash, wire length and SHA3-256) and a fixed-seed uniqueness
proof and token spend. Tests `known_answer_vector*` recompute them; `proofs_are_deterministic_for_fixed_seeds`
checks bit-for-bit determinism. Seed-taking provers exist only under `cfg(test)`.

## 8. Sizes and timings (MEASURED, this host under heavy load; not a phone)

Host: WSL2 on a 24-core machine shared with other jobs, `--release`, `CARGO_BUILD_JOBS=4`; one run
each, so timings are noisy (an earlier run under load 50 gave 4.4 s to 20.2 s proving).

| Proof | depth | prove | verify | wire bytes |
|---|---|---|---|---|
| credential presentation | 3 | 1.7 s | 23 ms | 645 025 |
| credential presentation | 10 | 2.8 s | 24 ms | 703 075 |
| credential presentation | 20 | 4.2 s | 23 ms | 764 317 |
| credential presentation | 32 | 8.0 s | 23 ms | 828 747 |
| uniqueness | 20 | 3.8 s | 22 ms | 758 358 |
| token spend (KAT, depth 3) | 3 | n/a | n/a | 642 744 |
| signed root (ML-DSA-65) | | n/a | n/a | 3 387 |

**Proof size is not phone-ready**: about 0.65 to 0.83 MB per proof at 96 queries and blowup 16. The
target of 200 KB is reachable only with a different PCS: a WHIR-style proof in proven
(unique-decoding) mode is about 330 to 400 KiB at 128-bit, and at most 200 KB only under WHIR's unproven
conjecture 4.12 (INHERITED from the survey, not measured here).

## 9. Limitations and open items

1. **F1 hiding-row guard and attack test.** `require_hiding_rows` (trace height
   `>= queries + 2*[EF:F] + 16 = 128`) is enforced and tested for every statement and depth 1..=32.
   `src/anon/tests_f1.rs` demonstrates the attack on a toy AIR with a constant secret column: with
   h = 8 hiding rows (test-only seeded config, guard bypassed) the solver recovers `t` from the real
   opened values of a real proof (16 equations, 9 unknowns, full rank). The guard refuses h = 8, and at
   the production floor h = 128 the system (16 OOD + 96 query equations, 129 unknowns) is rank-deficient
   with `t` outside the row space, so `t` is not determined. Caveat: at h = 128 the 96 query openings are
   modelled at assumed points rather than extracted from a proof; rank and row-space membership depend
   only on the opened points, not on secret values. The issuance trace has 256 rows (6 permutations), above the floor.
2. No ZK simulator proof for `HidingFriPcs` composed with these AIRs (O4); no external review of
   Poseidon2 round counts; no third-party KAT.
3. The transparent provers of the v0 AIR modules (`prove_credential_bb` and friends) remain public in
   `lib_q_zkp::air` (frozen v0 code, outside this change) and leak the witness. The
   v1 AIR modules are `pub(crate)` (nothing outside the crate can assemble a v1 proof with a
   caller config; `tests/anon_api_surface.rs` greps `air/mod.rs` to keep it so).
4. `Holder`/witness scrubbing is partial (section 5). Trace generation branches on secret bits
   (not constant time); `subtle` is used only for commitment comparison.
5. Token and credential statements can only range-check slots 0 and 1; expiry for tokens is by
   revocation only. The `InMemoryNullifierStore` is not persistent.
6. Anonymity-set partitioning by issuer and epoch; issuer hiding not built; device binding absent;
   proof size not phone-ready (section 8); QROM-proven parameters not used (section 6).
7. Wire tag, Fiat-Shamir tag and signed-root strings say `v0` (wire version 0 of scheme v1); the hash
   and derivation customization strings say `libq.anon.v1.*`.
