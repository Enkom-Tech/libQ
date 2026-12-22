# PQ privacy tracks: lattice anonymous credentials, a PQ VRF for key transparency, lattice blind tokens

> **Note:** `lib-q-lattice-zkp` (and `lib-q-ring-sig`) were removed from libQ after an audit found unsound parameters and missing zero-knowledge; references below are historical.

Status: research evaluation, 2026-12-01. Tree: `main` at `cddd3d78`. **No crate code changed.**
**Everything here is RED and needs a cryptographer's review before anyone relies on it** (section 6
lists every claim this note makes, so that review has a checklist).

This note covers three research tracks:

1. lattice anonymous credentials in `lib-q-lattice-zkp`;
2. a post-quantum VRF for the index of a key-transparency (KT) log;
3. lattice blind tokens (`lib-q-blind-token`, plus the blind-issuance path of `lib-q-lattice-zkp`).

For each one it gives the current state, the published work, and a maturity recommendation. It
feeds the lattice-versus-STARK comparison for anonymous credentials, together with the STARK
credential/membership measurements (`lib-q-zkp/docs/anon-cred-wire-fork-recommendation.md`).

Evidence labels:

- **VERIFIED**: run or read here, with the command or file named.
- **INHERITED**: taken from another document in this tree and not re-run.
- **ABSTRACT**: read from the paper's ePrint abstract page only (fetched 2026-12-01). The paper
  body was not read.
- **INFERRED**: reasoning from verified facts. Not measured.
- **NOT CHECKED**: not examined.

## 1. Summary

| track | what exists in libQ | maturity for adoption | recommendation |
|---|---|---|---|
| lattice anonymous credentials | `lib-q-lattice-zkp` wire v0: Ajtai commitments, opening/linear Σ-proofs, issuer-keyed "blind issuance". **No anonymous presentation**: a presentation sends the credential opening in the clear and is linkable to issuance (section 2.2). The BLNS/LaZer port is the public-parameter layer only. | **not adoptable**. Research. Not a credential system yet. | Do not label anything built on `BlindIssuance` as anonymous or unlinkable. For the lattice side of the D5 comparison, use LaZer's own measurement (external code) or a PoK of an ML-DSA signature (ePrint 2026/2961). Do not use this crate. |
| PQ VRF for a KT index | nothing in libQ. No VRF of any kind (section 3.1). | **not adoptable**. No standard, and no scheme fits a KT log. | Keep the salted K12 index with rate limits and PIR lookups. Rename what the KT code calls a `vrf_index`, because it is not a VRF. Revisit if a standards body takes up a PQ VRF. |
| lattice blind tokens | `lib-q-blind-token` (PROVISIONAL, GPV credential + re-randomised ZK redemption, 508 938 B token). | **not adoptable as a token**. A credential can be redeemed any number of times (section 4.2), so it cannot rate-limit or carry postage. | Keep batch-issued, issuer-linkable admission tokens for v1. Track ML-DSA-based blind signatures (ePrint 2026/2961) and Atlantis (2026/1248). Fix the three defects in section 4.2 before any further integration. |

The **verified defects** in sections 2.2 and 4.2 are the main new result. Each one was reproduced
with a scratch test, listed in appendix A, which was run and then deleted from the tree:

The appendix A tests, copied verbatim into `lib-q/tests/scratch_a1.rs` and
`lib-q-blind-token/tests/scratch_a2.rs`, run, then deleted:

```
$ cargo test -p lib-q --test scratch_a1
test issuer_view_links_presentation ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

$ cargo test --release -p lib-q-blind-token --test scratch_a2
test one_credential_many_tokens_and_unchecked_norm ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

An earlier variant of A.2 with `println!` printed the two figures quoted below:

```
A: 3 distinct verifying tokens from 1 credential on 1 nonce; token bytes = 508938
B: malicious x'[0] max |coeff| = 1123706879301810 (honest S_SIGN = 5248)
B: unblind accepted the long preimage; redeem result is_ok = false
```

## 2. Track 1: lattice anonymous credentials (`lib-q-lattice-zkp`)

### 2.1 What is implemented (VERIFIED, read from source)

- Ajtai commitments over the ML-DSA ring (`n = 256`, `q = 8 380 417`). Opening, linear-relation,
  amortised, nullifier-bound and hierarchical-Merkle Σ-proofs with committed-first-message
  Fiat–Shamir (`src/sigma/*`, `DESIGN.md` §4).
- `BlindIssuance` (`src/blind.rs`). The user sends `Com_blinded = Com(user + blind)`. The issuer
  returns an opening proof of **its own** commitment `issuer_com`, with a Fiat–Shamir context that
  absorbs `Com_blinded`. In effect this is a Fiat–Shamir signature on `Com_blinded` under public key
  `issuer_com`. The user then sums the two openings.
- `AnonymousToken` / `SpendingProof` (`src/token.rs`). A commitment, a header (serial, origin,
  epoch) and an opening proof.
- `src/lazer/` (feature `lazer-compat`). In that module's own words it is "only the public-parameter
  layer of LaZer's BLNS anonymous-credential demo … Nothing in this module proves or verifies
  anything". The BLNS presentation itself (ABDLOP, LNP22, the Falcon issuer) is **not** ported.

### 2.2 Verified defects and overstated claims

All five were reproduced by the appendix A.1 test, which uses the crate's public API with the
integration test's pilot parameters.

| # | observation | claim it contradicts | severity (INFERRED) |
|---|---|---|---|
| L1 | The verified bundle carries `com_blinded` and `issuer_proof` **byte-identical** to what the issuer produced and saw at issuance (`assert_eq!` on both). | `BLIND_ISSUANCE.md` "Security goals: Blindness" reads as blind-signature blindness. In fact the issuer, colluding with any verifier, links every presentation to its issuance. Only the *content* is hidden from the issuer. | high for any "anonymous" use. None for content confidentiality. |
| L2 | `BlindIssuance::verify` takes `token_opening` (the full witness) and recomputes `commit(token_opening)`. The verifier learns the whole credential opening. | The crate is described as "anonymous credentials". A presentation is not zero-knowledge. | high for any "anonymous" use |
| L3 | `registry_nullifier(com, realm) = SHAKE256(com ‖ realm)` is computed from the commitment the issuer already logged. The issuer computes every user's nullifier for every realm. | Nullifiers are presented as Sybil-resistance tags. They are not unlinkable against the issuer. | medium |
| L4 | `SpendingProof::verify` checks `self.serial == expected_serial` and then verifies the opening proof, which does **not** absorb the serial. The same proof verifies under an arbitrary serial (test: serial replaced with `0xEE…`, verify passes). | `DESIGN.md` §6: "Application registries reject double-spends by serial". If the serial comes from the presenter, a user re-spends one token under fresh serials. A registry must key on the commitment instead. | medium (double spend, if the registry keys on the serial) |
| L5 | After `finalize`, `token_opening.message = user_message + blind_message` (the test checks that coefficient 0 is no longer the serial byte). | `DESIGN.md` §6: one Σ-proof "simultaneously certifies … the opening encodes header (serial, origin, epoch)". That holds only for an unblinded `opening_from_token_fields` opening. It never holds for a token that went through `BlindIssuance`, and the opening proof never checks the header in any case. | low (documentation), but it hides L4 |

One more property, INFERRED from the protocol and not a test: the issuer attests a commitment it
cannot open, and nothing proves anything about the content to the issuer. A `BlindIssuance` bundle
therefore certifies "the issuer signed *some* commitment", not any attribute. That is correct for a
token, whose content is a random serial. It is wrong for a credential, whose attributes the issuer
must vet.

### 2.3 Parameters (INHERITED)

The external LaZer BLNS parameter set has about 1 bit of margin over 128 on the estimator's default
model. It falls below 128 on three of the six cost models tried, and no model reaches the ≥ 138-bit
target (`docs/lazer-blns-parameter-note.md` §1, `lib-q-zkp/docs/blns-138bit-parameter-set.md`). The
29.1 KB presentation size is LaZer's own C code, not libQ code
(`anon-cred-wire-fork-recommendation.md` §1).

### 2.4 The "about 125 KiB per presentation" figure

The privacy review's maturity table quotes "about 125 KiB per presentation" for lattice anonymous
credentials. In this tree, 125 KiB is the constant `WIRE_BUDGET_PRESENTATION_BYTES = 125 * 1024`
(VERIFIED, `lib-q-lattice-zkp/src/profile.rs:37`). That is a byte **budget cap** for wire v0, and
the presentations it caps are the non-anonymous ones of section 2.2. It is not the measured size of
an anonymous presentation. The measured v0 sizes are 3 977 B (token opening) and 4 009 B (spend)
(INHERITED, `DESIGN.md` §10). Neither is an anonymous credential either.

### 2.5 Published work worth tracking (ABSTRACT unless stated)

- **ePrint 2026/2961, "Post-Quantum Anonymous Credentials and Blind Signatures from ML-DSA".** A
  ZK-PoK of an ML-DSA-44 signature on a private 32-byte message, about 87 KB. A blind signature
  about 88 KB. Applied to ISO/IEC 18013-5 mdoc with ML-DSA, including device binding. Hash-based
  ZK (SmallWood+, sum-check/GKR). **This is the most relevant result for us.** The issuer keeps an
  unmodified ML-DSA signer, which is exactly what the "mature" batch-issuance row of the privacy
  review already deploys (ML-DSA-65). An anonymous upgrade could therefore come later without
  changing the issuer. It also makes the lattice-versus-STARK framing partly a false choice: the
  signature is lattice and the proof is hash-based.
- ePrint 2026/2473 (issuer-hiding blind signatures from ML-DSA + VOLE-in-the-head) and 2026/2615
  (GordieHowe): cited in the board's radar backfill. **NOT CHECKED** here.
- LaZer / LNP22 BLNS (CCS 2024): the external reference implementation (INHERITED, see 2.3).

### 2.6 Recommendation (track 1)

**Research. Not adoptable.** The crate contains building blocks, not an anonymous credential
system. For the D5 lattice-versus-STARK comparison:

1. Do not cite `lib-q-lattice-zkp` as the lattice candidate. Cite LaZer BLNS (29.1 KB, ~1-bit
   margin) and the ML-DSA PoK of 2026/2961 (~87 KB, abstract) as the lattice-signature candidates.
2. Correct the privacy review's "about 125 KiB" figure as described in 2.4.
3. Before any consumer relies on them, fix or re-word L1–L5 (follow-ups in section 5).

## 3. Track 2: a post-quantum VRF for a key-transparency index

### 3.1 State (VERIFIED)

- libQ has no VRF. `rg -n -w -i 'vrf|ecvrf|key transparency' --glob '!vendor'` finds nothing
  except FN-DSA `vrfy` (verify) identifiers. `lib-q-prf` is a Legendre/Gold PRF pilot with no
  public verifiability.
- The KT index in the consumer protocol is `K12("…kt.index.v0" ‖ epoch_salt(e) ‖ gid)`, with
  `epoch_salt` computed from public inputs (log id, epoch). Anyone who knows a GID can compute it.
  The code's own doc comment names it `vrf_index` and notes a log-keyed VRF as a permitted
  substitute. The privacy review records this as finding F13s, severity Low.

### 3.2 What a KT log needs from a VRF (INFERRED)

The CONIKS/SEEMless/OPTIKS lineage and the IETF KEYTRANS drafts use a VRF so that the log can
publish an index that is (a) pseudorandom, so the tree cannot be enumerated for known identifiers
without a query, and (b) **unique and verifiable**, so the log cannot hand two clients two
different indices for the same label. The KT setting adds two requirements most PQ VRFs do not
meet:

- **Unbounded evaluations under one key.** The log evaluates one key on every label it holds, which
  can be millions.
- **The proof travels with every lookup.** Proof size multiplies by lookup volume.

### 3.3 Published PQ VRFs (ABSTRACT)

| work | basis | sizes | fit for a KT index |
|---|---|---|---|
| LB-VRF, Esgin et al., FC 2021 (ePrint 2020/1222) | Module-SIS/LWE | 84 B output, ~5 KB proof | **poor**: few-time ("we need to restrict the number of VRF outputs per key pair"). A log key would need rotating after a handful of labels, which defeats one verifiable index per label. INFERRED from the abstract. The exact bound is NOT CHECKED. |
| Key-updatable hash-based VRF (ePrint 2026/052) | XMSS-style, hash + PRG | not in abstract | **poor to unknown**: stateful and key-updatable, so evaluations are bounded per key state. Not checked further. |
| Lattice ring VRFs (ePrint 2026/772) | lattice | n/a | **irrelevant**: it hides the signer within a ring, a different goal. |
| Isogeny VRFs (ePrint 2026/2856, 2026/1623) | group actions / radical isogenies | n/a | **avoid**: 2026/2856 shows existing CSIDH-512/SCALLOP VRF parameters are insecure. 2026/1623 breaks the Asiacrypt 2025 radical-isogeny VRF (two outputs per input, key recovery in 1 536 queries). |
| generic: VRF = PRF under a committed key + ZK proof of correct evaluation | any hash PRF, proved with the libQ STARK stack | ESTIMATE: tens to hundreds of KB per proof (by analogy to the STARK membership proofs, ~0.95–1.2 MB INHERITED, which prove far more) | **buildable, not designed**. Uniqueness rests on the binding of the key commitment plus PRF determinism. Pseudorandomness rests on ZK. No analysis exists, and the per-lookup cost is high. |

The board's earlier paper scan found no post-quantum key-transparency paper for 2023–2026
(INHERITED). This search found none either.

### 3.4 How much a PQ VRF would buy here (INFERRED)

The leak a VRF closes is narrow. Someone who already knows a GID can test whether it is in the
tree. GIDs are derived from keys, so they cannot be guessed by enumeration. Under the pairwise
pseudonym design, an identifier a party knows is one it was already given. The residual risk is
already rated Low, and lookups by PIR remove the query-side leak. A KB-to-MB proof on every lookup,
with no standard behind it, does not pay for that.

### 3.5 Recommendation (track 2)

**Research. No scheme to adopt.** Keep the salted K12 index with rate limits and PIR. Stop calling
it a VRF (`vrf_index` in the KT code and the handles document's "vrf_index"), so that nobody later
assumes uniqueness or pseudorandomness against a querier. Re-open the question when (a) a standards
body specifies a PQ VRF, or (b) a many-time lattice VRF with KB-size proofs and a public analysis
appears. Do not adopt an isogeny VRF.

## 4. Track 3: lattice blind tokens

### 4.1 What is implemented (VERIFIED, read from source)

`lib-q-blind-token`, PROVISIONAL. Issuance is **in the clear**: the issuer sees the attribute
`a_tok` (KVAC model, documented in `LIBQ_API.md` §7.5). The credential is a GPV preimage
`A·x = d·a_tok + d0` under an MP gadget trapdoor. Redemption is a fresh Lyubashevsky Fiat–Shamir
with aborts proof of short `(x, a_tok)`, with a nonce in the challenge. The ring is `N = 1024`,
`q ≈ 2^51`. Measured token size: **508 938 B** (appendix A.2 output). The estimated Module-SIS
level is ≈143-bit classical / ≈130-bit quantum core-SVP (INHERITED, `LIBQ_API.md` §3; ~2 bits of
quantum headroom).

The `lib-q-lattice-zkp` blind-issuance path (section 2) is the other "blind token" in the tree. L1
and L4 apply to it: it is linkable and its serial is not bound.

### 4.2 Verified defects and overstated claims

| # | observation | claim it contradicts | severity (INFERRED) |
|---|---|---|---|
| T1 | One credential yields any number of distinct tokens that all verify, **on the same nonce** (3 of 3 in the test, pairwise distinct). The token carries no serial, nullifier or other stable value, so a redemption ledger has nothing to key on. | `scheme.rs` module doc and `LIBQ_API.md` §3: "One-more unforgeability … a user cannot redeem more tokens than were issued". What holds is weaker: no token without *some* credential. `LIBQ_API.md` §7.6 puts double spending "out of scope … the consumer's concern", but the consumer has no stable value to put in a ledger. | **high** for the token use case (rate limits, postage, paid relays): the primitive does not do it |
| T2 | `unblind` checks `A·x = u` but never checks that `x` is short. A malicious issuer's preimage `x' = x + e` with `A·e = 0` (max \|coeff\| 1.12·10^15 against a signing width of 5 248) is accepted, and `redeem` then fails. | `unblind` doc: "checks the signature is valid". A GPV signature is valid only if it is also short. | low: denial. The issuer can make chosen clients' credentials unredeemable, and the client finds out only at redemption |
| T3 | (INFERRED, **not tested**) A moderately long `x` that still passes the `BETA_Z` check would push `‖c·w‖` past what `REJECT_KAPPA` covers, so the `min(1.0)` clamp fires more often and the accepted `z` stops being independent of the witness. Clients holding such a credential would then be statistically distinguishable at redemption. Same family as ePrint 2026/2043 (issuer-crafted responses that make honest-user behaviour depend on hidden state). | `LIBQ_API.md` §3 "Blindness / unlinkability: statistical HVZK". That holds only for an honest-issuer credential distribution. | unknown. Closed by the same norm check as T2. |

### 4.3 Published work (ABSTRACT unless stated)

- **ePrint 2026/1248, Atlantis**: lattice anonymous tokens with a private metadata bit, publicly
  verifiable, Fischlin paradigm, Falcon-512 + LNP22. 70 KB issuance traffic, 129 KB tokens. The
  first PQ construction for this primitive.
- **ePrint 2026/2961**: ML-DSA blind signature, ~88 KB (see 2.5). One signature per token, so
  one-show is natural if the signed message is a serial the verifier logs.
- ePrint 2026/1690 (concurrently secure compact blind signatures from Module-SIS), 2026/1084
  BRaccoon and 2026/2870 BMRaccoon: from the board's radar backfill, **NOT CHECKED** here.
- **ePrint 2026/2043, "Failure Is Not Silent"**: the abort/no-abort outcome of an honest user's
  final verification is a one-bit oracle on the hidden message. Several published blindness and
  request-privacy proofs are false because of it. Relevant to T2/T3 and to any homomorphic-blinding
  design such as `BlindIssuance`.
- ePrint 2026/2402 (breaks the blindness of the Crypto'20 lattice blind signature) and 2026/2928
  (key recovery on the maliciously secure PQ Dark Matter OPRF): from the board's radar backfill,
  **NOT CHECKED** here. They are why the privacy review's "several published lattice
  blind-signature schemes have been broken and repaired" is still current.

### 4.4 Recommendation (track 3)

**Not adoptable as a token.** `lib-q-blind-token` is an unlinkable multi-show "holds a credential
from this issuer and epoch" proof. That is useful for anonymity-set membership, but it is not a
token: it cannot enforce one use per issuance (T1), and it is ~0.5 MB. For rate limits, postage
and paid-relay admission, keep the batch-issued tokens of the v1 admission design, which are
linkable to the issuer by construction. Track 2026/2961 (standard ML-DSA issuer, ~88 KB) and
Atlantis (129 KB) as candidates. Either would need a one-show mechanism, a published analysis
that survives the 2026/2043 abort-channel test, and a measurement on our reference phone.

## 5. Proposed follow-ups (not filed by this note)

1. `lib-q-blind-token`: reject a non-short `x` in `unblind` (T2, T3). Small, testable. RED.
2. `lib-q-blind-token`: either add a one-show mechanism (a nullifier proved in ZK, e.g. a PRF of
   `a_tok` bound to the epoch, which `LIBQ_API.md` §7.6 already names as a follow-up), or correct the
   "one-more unforgeability" wording to what holds (T1). RED.
3. `lib-q-lattice-zkp`: correct `BLIND_ISSUANCE.md` "Blindness" and `DESIGN.md` §6 (L1, L2, L5).
   Bind the serial into the spend proof's Fiat–Shamir context, or document that a registry must key
   on the commitment (L4). State that `registry_nullifier` is issuer-computable (L3). RED.
4. Consumer protocol privacy review: replace "about 125 KiB per presentation" (section 2.4).
   Rename the KT `vrf_index` (section 3.5).

## 6. Claims made here, for the RED review

| claim | section | evidence |
|---|---|---|
| `BlindIssuance` presentations are linkable to issuance by issuer + verifier collusion | 2.2 L1 | VERIFIED (test A.1) |
| `BlindIssuance::verify` reveals the full credential opening | 2.2 L2 | VERIFIED (source + test A.1) |
| `registry_nullifier` is issuer-computable | 2.2 L3 | VERIFIED (test A.1) |
| the spend proof does not bind the serial | 2.2 L4 | VERIFIED (test A.1) |
| the blinded token opening does not encode the header | 2.2 L5 | VERIFIED (test A.1) |
| the issuer attests no attribute content | 2.2 | INFERRED |
| "125 KiB" is a budget constant, not a presentation size | 2.4 | VERIFIED (`profile.rs:37`) |
| libQ has no VRF | 3.1 | VERIFIED (`rg`) |
| LB-VRF is few-time, so it is unfit for a KT log | 3.3 | ABSTRACT + INFERRED |
| a generic PRF + STARK VRF would be unique and pseudorandom | 3.3 | INFERRED, no analysis |
| a PQ VRF has low marginal value here | 3.4 | INFERRED |
| `lib-q-blind-token`: one credential gives unboundedly many valid tokens | 4.2 T1 | VERIFIED (3 tokens, test A.2) |
| `unblind` accepts a non-short preimage | 4.2 T2 | VERIFIED (test A.2) |
| a long-but-passing `x` breaks redemption HVZK | 4.2 T3 | INFERRED, **not tested** |
| paper summaries | 2.5, 3.3, 4.3 | ABSTRACT only, bodies unread |

## Appendix A. Reproduction tests (run once, not committed)

They are not committed because they assert the current, defective behaviour. As regression tests
they would pin the defects in place. To reproduce, copy each one into the named directory and run
the command in section 1.

### A.1 `lib-q/tests/`: `lib-q-lattice-zkp` linkage and binding

```rust
use lib_q_lattice_zkp::{
    AjtaiParameters, AnonymousToken, BlindIssuance, BlindRequest, IssuerCommitmentParams,
    LatticeZkpProfileV0, TOKEN_EPOCH_LEN, TOKEN_ORIGIN_LEN, TOKEN_SERIAL_LEN, commit,
    opening_from_token_fields, prove_opening, registry_nullifier,
};
use lib_q_random::new_deterministic_rng;

const TAU: usize = 39;
const ZB: i32 = lib_q_lattice_zkp::profile::V0_Z_INF_BOUND;

#[test]
fn issuer_view_links_presentation() {
    let ip = IssuerCommitmentParams {
        issuer_matrix_seed: [0x71u8; 32],
        params: AjtaiParameters::new(2, 1),
        profile_id: LatticeZkpProfileV0::token_spend_v0().profile_id,
    };
    let key = ip.commitment_key();
    let mut rng = new_deterministic_rng([9u8; 32]);
    let user = opening_from_token_fields(2, 1, &[7u8; TOKEN_SERIAL_LEN],
        &[3u8; TOKEN_ORIGIN_LEN], &[1u8; TOKEN_EPOCH_LEN]).unwrap();
    let (req, st) = BlindIssuance::request(&mut rng, &ip, user).unwrap();
    let issuer_log_com = req.com_blinded.clone();                       // issuer records this
    let issuer_sk = lib_q_lattice_zkp::sigma::opening::sample_random_opening(&mut rng, &key);
    let resp = BlindIssuance::issuer_sign(&mut rng, &ip,
        &BlindRequest { com_blinded: req.com_blinded.clone() }, &issuer_sk, b"realm", TAU, ZB, 512).unwrap();
    let issuer_log_proof = resp.issuer_proof.clone();                   // and this
    let bundle = BlindIssuance::finalize(st, resp).unwrap();
    BlindIssuance::verify(&ip, &commit(&key, &issuer_sk), &bundle, b"realm", TAU, ZB).unwrap();
    assert_eq!(bundle.com_blinded, issuer_log_com);                     // L1
    assert_eq!(bundle.issuer_proof, issuer_log_proof);                  // L1
    assert_eq!(commit(&key, &bundle.token_opening), issuer_log_com);    // L2
    assert_eq!(registry_nullifier(&bundle.com_blinded, b"sybil-realm"),
               registry_nullifier(&issuer_log_com, b"sybil-realm"));    // L3
    let proof = prove_opening(&mut rng, &key, &bundle.token_opening, &bundle.com_blinded,
        b"spend", TAU, ZB, 512).unwrap();
    let tok = AnonymousToken { commitment: bundle.com_blinded.clone(), serial: [7u8; 32],
        origin: [3u8; 16], epoch_le: [1u8; 8], opening_proof: proof };
    let mut spend = tok.spend();
    spend.serial = [0xEEu8; TOKEN_SERIAL_LEN];
    spend.verify(&key, &tok.commitment, b"spend", TAU, ZB, &[0xEEu8; TOKEN_SERIAL_LEN])
        .expect("same proof verifies under an arbitrary serial");      // L4
    assert_ne!(bundle.token_opening.message.0[0].coeffs[0], 7);         // L5
}
```

### A.2 `lib-q-blind-token/tests/` (uses that directory's `common` module)

```rust
mod common;
use common::{EPOCH, ISSUER_KEY_ID, det_rng};
use lib_q_blind_token::lattice::ring::{centered_coeffs, const_poly, ring_add, ring_sub};
use lib_q_blind_token::{blind, blind_sign, keygen_issuer, redeem, unblind, verify};

#[test]
fn one_credential_many_tokens_and_unchecked_norm() {
    let mut rng = det_rng(0x55);
    let (pk, sk) = keygen_issuer(&mut rng, ISSUER_KEY_ID, EPOCH);
    let (req, st) = blind(&mut rng, &pk);
    let resp = blind_sign(&mut rng, &sk, &req);
    let cred = unblind(&pk, &st, &resp).expect("honest credential");
    let nonce = b"one-request-context";
    let toks: Vec<_> = (0..3).map(|_| redeem(&mut rng, &pk, &cred, nonce).unwrap()).collect();
    assert!(toks.iter().all(|t| verify(&pk, nonce, t)));                // T1
    assert!(toks[0] != toks[1] && toks[1] != toks[2] && toks[0] != toks[2]);
    // T2: x' = x + e with A·e = 0, using A[0] = 1: e = (-a_1, 1, 0, ...)
    assert_eq!(centered_coeffs(&pk.a.cols[0]), centered_coeffs(&const_poly(1)));
    let mut bad = resp.clone();
    bad.x[0] = ring_sub(&bad.x[0], &pk.a.cols[1]);
    bad.x[1] = ring_add(&bad.x[1], &const_poly(1));
    let bad_cred = unblind(&pk, &st, &bad).expect("unblind accepts a non-short preimage");
    assert!(redeem(&mut rng, &pk, &bad_cred, nonce).is_err());
}
```
