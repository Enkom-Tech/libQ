# FROZEN WIRE — unlinkable set-membership proof (`libq.zkfri.membership.v0`)

**Crate:** `lib-q-zkp` · **Wire version:** `v0` (envelope version byte `0x01`) ·
**Status: FROZEN (byte layout) — TIER RED, PENDING HUMAN CRYPTOGRAPHER SIGN-OFF.**

> The **byte layout** in this document is frozen and interoperable: the public-statement
> encoding and the envelope header below MUST NOT change under wire version `v0`. Freezing the
> *bytes* is independent of the *security* sign-off — the soundness / zero-knowledge claims of
> the underlying proof remain **RED** and gated on the O1–O4 obligations in
> [`membership-freeze-gate-review.md`](membership-freeze-gate-review.md). A
> consumer MAY pin these bytes for interop; it MUST NOT treat the privacy/soundness as
> load-bearing until O1–O4 are signed off by a human cryptographer.

This is the lib-Q side of `lib-q-zk-fri` per the unlinkable-membership-v0 spec
§5.2 / §7 / §9 and the PQ-hash duality contract (§9). It backs consumer modes **M1** (pseudonymous)
and **M2** (unlinkable).

---

## 1. Field and element encoding (normative)

- **In-circuit / digest field:** `PoseidonField = Complex<Mersenne31> = GF(p²)`, `p = 2³¹−1`.
  Each field element is the quadratic-extension pair `(real, imag)` of `Mersenne31`.
- **Element wire encoding (8 bytes):** `real ‖ imag`, each a **canonical** `Mersenne31` value
  in `[0, 2³¹−2]` encoded as **little-endian `u32`** (`as_canonical_u32().to_le_bytes()`).
  - Decode is **canonical-checked**: any limb `≥ 2³¹−1` is **rejected** (not reduced), so the
    byte encoding of every public value is **injective** (freeze-gate O6). Applies to
    `merkle_root_from_bytes`, `wide_digest_from_bytes`, `ctx_from_bytes`.

A "wide digest" (root / leaf / Merkle node / nullifier) is **5 field elements** =
`WIDE_DIGEST_ELEMS`, i.e. **40 bytes** (`WIDE_DIGEST_BYTES`). Five ~62-bit `GF(p²)` cells clear
the ≥256-bit digest / ≥128-bit-collision requirement of unlinkable-membership-v0 §9.

---

## 2. Public statement — `PUBLIC_STATEMENT_BYTES = 136` (FROZEN)

The verifier-visible statement is `root ‖ ctx ‖ N ‖ signal`:

| Offset | Width | Field | Elements | Meaning |
|-------:|------:|-------|---------:|---------|
| `0`    | `40`  | `root`   | 5 × `GF(p²)` | Published group commitment root `R_zk` (canonical Merkle root). |
| `40`   | `16`  | `ctx`    | 2 × `GF(p²)` | Context string (linkage domain); public input to the nullifier. |
| `56`   | `40`  | `N`      | 5 × `GF(p²)` | Nullifier `N = H(domain ‖ t ‖ ctx)`. |
| `96`   | `40`  | `signal` | 5 × `GF(p²)` | Digest of the payload the proof accompanies (§2.2). NOT a nullifier input. |
| —      | `136` | total    | 17 × `GF(p²)` | `root(40) ‖ ctx(16) ‖ N(40) ‖ signal(40)`. |

Built/parsed by `membership::public_statement_bytes` / `membership::decode_public_statement`.
The decoder requires **exactly** 136 bytes: any other length is an error (`InvalidState`,
operation `decode_public_statement`) from the `Result` API and `false` from the FFI verifier.
There is no fallback to a statement without `signal`. This matches the freeze-gate review's
"Public values = `[root(5) ‖ ctx(2) ‖ N(5) ‖ signal(5)]` (17 elements)".

> **In-place change before launch.** An earlier revision of this wire froze a 96-byte
> `root ‖ ctx ‖ N` statement with no `signal`. That statement did not bind the payload, so a
> captured `(N, proof)` could be re-posted next to any other payload (for e-voting: any other
> ballot ciphertext, overwriting the voter's ballot under a "last one per nullifier wins" rule)
> without the secret `t`. The 96-byte statement is **retired, not versioned**: the wire version
> string and envelope version byte are unchanged, the signal-less statement is rejected, and a
> proof produced for it does not verify under the current AIR (its trace width differs, and the
> width is absorbed into the transcript). Consumers that pinned 96 bytes must move to 136.

### 2.1 `ctx` reconciliation with the consumer (consumer-side decision)

The consumer derives `ctx` as a **32-byte K12 digest** under label `libq.member.ctx.v0`
(`group_id ‖ epoch ‖ topic`), per unlinkable-membership-v0 §5.1/§9 and the K12 domain-separation
registry. The lib-Q **circuit input is 2 `GF(p²)` elements = 16 bytes**, NOT 32. The mapping from
the consumer's 32-byte K12 `ctx` into the circuit's `[2 × GF(p²)]` input is **the consumer's to fix**
and MUST be deterministic and identical on prover and verifier.

**Effective ctx separation = ~124 bits (corrected).** Each `GF(p²)` element is a
**pair** `(real, imag)` of canonical `Mersenne31` limbs (`< 2³¹−1`, ~31 bits *each*), so one
element ≈ 62 bits and the 2-element / 4-limb `ctx` domain is `(2³¹−1)⁴ ≈ 2¹²⁴`. The AIR ingests
`ctx` at **full width** — `field_from_canonical_le` fills both limbs; the nullifier sponge absorbs
both whole elements (`state[absorbed] += e` over the full extension element, RATE 2); and the row-0
binding `ctx_cols[i] == pub_ctx[i]` is full extension-field equality — so there is **no in-circuit
entropy reduction**. Consequently: **any-pair birthday ≈ 2⁶²**, **targeted de-link
(second-preimage, force a chosen context onto a victim's `ctx`) ≈ 2¹²⁴**. The verifier *pins* `ctx`
to the expected operation context (unlinkable-membership-v0 §5.4 `BadContext`), so the operative
de-link attack is the **targeted ~2¹²⁴**, not the birthday. lib-Q's byte decode is **injective**
(O6), so two distinct accepted 16-byte `ctx` never collide in-circuit — the *only* collision surface
is the consumer's own 32→16-byte compression into the 124-bit canonical domain.
> An earlier draft of this section said "~62 bits / ~2³¹ birthday" — that was an **undercount** (it
> counted one limb, ~31 bits, per `GF(p²)` element instead of the real+imag pair, ~62 bits). The
> correct figures are ~124 bits / ~2⁶² birthday / ~2¹²⁴ targeted.

**Consumer mapping note (corrected rejection rate).** lib-Q's decoders **reject** any limb `≥ 2³¹−1`, and
a uniform 4-byte word is non-canonical with probability `(2³¹+1)/2³² ≈ ½` (NOT ~`2·2⁻³¹`), so a
naïve "decode the first 16 bytes" lands fully canonical only ~`1/16` of the time. The consumer's mapping must
therefore land in the canonical domain — recommended: derive each of the 4 `Mersenne31` limbs by
reducing a fresh ≥40-bit K12 word mod `2³¹−1` (negligible ~`2⁻³³` bias) and serialize canonically
(`as_canonical_u32` LE), giving the full ~124-bit `ctx` with no rejection loop.

**Freeze decision.** `CTX_ELEMS = 2` / `CTX_BYTES = 16` is **frozen for `v0`**: ~2¹²⁴ targeted /
~2⁶² birthday is sufficient for the linkage-domain-separation role (`ctx` is not a security-bearing
collision target like the Merkle nodes, which are 5 elements / ≥128-bit by §9). If the consumer later needs
full 256-bit in-circuit `ctx` separation, that requires a **wider `CTX_ELEMS`** at a future wire
revision (`v1`).

### 2.2 `signal` — the bound payload digest (normative)

`signal` binds the proof to one payload (e.g. one ballot ciphertext). It is a separate public
input from `N` on purpose: `N = H(domain ‖ t ‖ ctx)` must stay stable across one member's
re-submissions under the same `ctx` (so they collide and the latest counts), while every
submission binds a different payload — the split Semaphore makes between `externalNullifier`
and `signalHash`.

- **Derivation** (`membership::membership_signal(payload)`):
  `X = cSHAKE256(payload, N = "", S = "libq.zkfri.membership.v0.signal")` (NIST SP 800-185),
  read as consecutive little-endian `u32` words; each word is masked to 31 bits and the value
  `2³¹−1` is skipped (rejection sampling), giving 10 canonical `Mersenne31` limbs; limbs pair up
  as `(real, imag)` of the 5 `GF(p²)` elements in order. Every limb is uniform on `[0, 2³¹−2]`,
  so `signal` always passes the canonical-checked decoder (§1). cSHAKE256 is used, not the
  in-circuit Poseidon-256, so payload binding does not rest on obligation O1.
- **Known answer:** `membership_signal(b"libq membership signal KAT")` =
  `2a9e1a19b63a4511ea4ca25978e970116cbe2a34c87f1b4cc601f123f5b5064cb39563609705f05e`
  (40 wire bytes, hex), pinned by `membership::signal::tests::known_answer_vector` and
  reproduced by an independent cSHAKE256 implementation.
- **Verifier rule:** the verifier MUST compute `signal` itself from the payload it received (for
  e-voting: the `kem_ciphertext` posted at that board leaf) and verify against that. A `signal`
  supplied by the submitter proves nothing.
- **In-circuit:** `signal` is bound to 5 committed trace columns on every row
  (`signal_col == public signal`, degree 1) and, like every public value, absorbed into the
  Fiat–Shamir transcript before any challenge is drawn. A proof for one `signal` does not verify
  for another (tested: `substituted_ballot_is_rejected`,
  `revote_nullifier_collides_and_each_ballot_binds`). The non-malleability argument and its
  open obligation are in the freeze-gate review (§5, O8).

---

## 3. Domain separator (baked circuit constant)

`domain = first 2 cells of H("libq.zkfri.membership.v0")` (`MEMBERSHIP_DOMAIN_STR`), a baked
**constant** in the AIR — not a witness, not a public input. Nullifier preimage is exactly
`domain(2) ‖ t(3) ‖ ctx(2)` = 7 `GF(p²)` elements (rate-2 sponge, `10*1` padding). Leaf preimage
is `t` (3 elements). (O3 covers cross-preimage separation.)

---

## 4. Proof envelope — `MembershipProofEnvelopeV0` (FROZEN header)

The raw `postcard(StarkProof)` bytes carry **neither** the public statement **nor** the
`ProofMetadata{tree_depth, digest_width}` the verifier needs to reconstruct the AIR. The
envelope prepends an **8-byte frozen header** so a byte-only (FFI)
consumer can verify from `&[u8]` alone.

| Offset | Width | Field | Notes |
|-------:|------:|-------|-------|
| `0` | `1` | `envelope_version` | `= 0x01` (`MEMBERSHIP_ENVELOPE_VERSION`). `0x00` reserved. |
| `1` | `1` | `tree_depth` | Real Merkle path depth, `1..=MAX_DEPTH` (`MAX_DEPTH = 64`). |
| `2` | `1` | `digest_width` | `= 5` (`WIDE_DIGEST_ELEMS`). Other values rejected. |
| `3` | `1` | `flags` | `= 0x01`: bit `0` = `zk` (hiding proof), **must be set**; bits `1..7` reserved = 0. Any other value is rejected. |
| `4` | `4` | `proof_len` | `u32` little-endian = `proof_bytes.len()`. |
| `8` | `proof_len` | `proof_bytes` | `postcard(StarkProof)` — **opaque, NOT frozen** (proof math/length is a parameter of the proof system per unlinkable-membership-v0 §7). |

`tree_depth` is **authenticated** at verify time against the proof's actual STARK trace height
(`1 << degree_bits == 2·max(next_pow2(tree_depth), 128)`) — the depth-confusion guard (O5).
`digest_width ≠ 5` and a clear hiding flag both fail closed.

> **Transparent proofs are no longer accepted.** Earlier revisions also accepted `flags = 0`, a
> proof made with a non-hiding PCS, which opens witness values: whoever held such a proof could
> learn `t`. The transparent prover and verifier are removed. Treat the `t` behind any transparent
> membership proof as disclosed. The layout and version byte are unchanged.

> **In-place change before launch (ZK depth rule).** An earlier revision checked the ZK path as
> `== 2·next_pow2(tree_depth)`, padding to as few as 8 rows. Such a hiding proof reveals more
> evaluations than it has masking rows, so a verifier can solve for `t`. The rule is **replaced,
> not versioned**: the wire version string, the envelope version byte and the envelope layout are
> unchanged, and **every hiding proof produced before the change stops verifying**; treat the `t`
> behind such a proof as disclosed.
>
> The same change gave proof-body field elements exactly one encoding: `Mersenne31` zero is
> written as `0` (earlier builds could write `p = 2³¹−1`) and a value `>= p` is refused. An
> earlier proof body that carries `p`, transparent ones included, no longer decodes. The body is
> not a frozen item (§6); this is recorded because old proofs are affected.

Codec: `membership::encode_membership_envelope` / `decode_membership_envelope`.

---

## 5. Byte-oriented FFI verify (the consumer seam)

```rust
// returns true iff the proof verifies against the canonical root and signal in the statement.
// never panics; any malformed input (including any length other than 136) → false.
// uses the PRODUCTION STARK config.
pub fn verify_membership_envelope(
    public_statement_bytes: &[u8],   // 136-byte root‖ctx‖N‖signal (§2)
    proof_envelope_bytes: &[u8],     // MembershipProofEnvelopeV0 (§4)
) -> bool
```

This is the single entry point a consumer `Verify(root, ctx, nullifier, signal, proof) → bool` FFI
seam needs. The consumer builds `signal` from the payload it received (§2.2).
Internally: `decode_membership_envelope` → `verify_unlinkable_membership_bytes` → the hiding
verifier on the production config.

Provers emit the wire with `prove_unlinkable_membership_zk` (OS-CSPRNG seeds) →
`encode_membership_envelope`.

---

## 6. What is frozen vs. not

- **FROZEN (`v0`):** element encoding (§1), the 136-byte public statement (§2) and the `signal`
  derivation (§2.2), the domain constant string (§3), the 8-byte envelope header + field
  semantics (§4), `verify_*` byte contract (§5). `WIDE_DIGEST_ELEMS = 5`, `CTX_ELEMS = 2`,
  `SIGNAL_ELEMS = 5`, `MAX_DEPTH = 64`.
- **NOT frozen:** the opaque FRI/STARK proof body bytes and their length; the Poseidon-256
  parameters (round counts) pending O1; the concrete FRI parameters (a `lib-q-zk-fri` parameter
  row per §7 "suite agility"). A change to any frozen item requires a new wire version byte,
  with two recorded pre-launch exceptions: the in-place replacement of the 96-byte signal-less
  statement (§2) and of the ZK depth rule (§4).

## 7. Tier / sign-off status

**RED — PENDING HUMAN CRYPTOGRAPHER SIGN-OFF.** Byte interop may be pinned now; the
soundness (O1 Poseidon round counts over `GF(p²)`, O2 capacity-5 truncation), domain-separation
(O3), and zero-knowledge (O4) claims are **not** discharged and remain blocking for GREEN. See
[`membership-freeze-gate-review.md`](membership-freeze-gate-review.md) §5.
