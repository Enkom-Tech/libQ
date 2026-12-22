# lib-q-zkp

Hash-based **STARK** proofs for lib-Q, built on the in-tree stack (`lib-q-stark` and related
crates). Optional integration with the **Plonky**-derived crates is available behind features (see
`Cargo.toml`). Rust only; there is no npm package.

**Unreviewed.** None of the statements below has had an external cryptographic review, and the
Poseidon/Poseidon2 round counts they rely on are unverified for these fields.

## Statements

Zero knowledge comes from the hiding PCS. These provers use it, with seeds drawn from the OS:

| Statement | Entry points |
|-----------|--------------|
| Unlinkable set membership with a nullifier (Arm A, Poseidon-256) | `membership::prove_unlinkable_membership_zk` / `verify_unlinkable_membership_zk` |
| The same over BabyBear (Arm B, Poseidon2) | `stark_baby_bear::prove_membership_bb_zk` / `verify_membership_bb_zk` |
| Credential with range-checked attributes | `air::narrow_credential_baby_bear::prove_credential_bb_zk` / `verify_credential_bb_zk` |
| Credential, blind issuance, personhood, rate-limited tokens (`libq.anon.v1`, feature `anon`) | `anon` |

The zero-knowledge property is argued from the hiding PCS construction; there is no simulator
proof.

## STARK core (not zero-knowledge)

`stark::StarkProver` / `StarkVerifier` with `stark::default_config` prove that a trace satisfies an
AIR. **They do not hide the trace:** proofs open trace values. The default config's FRI challenge
field is about 62 bits, so it is not a 128-bit configuration.

## Removed

The recovery-policy, preimage, Merkle-inclusion, identity, credential (`ip`), transaction,
state-transition, range-proof and recursive-aggregation provers were removed: they did not prove
what their names said (several accepted forged statements or revealed the witness). See the
workspace `CHANGELOG.md`.

## Where to read more

- [**docs/zkp-implementation.md**](../docs/zkp-implementation.md) — layout of `lib-q-zkp`, `lib-q-stark*`, `lib-q-plonky`.
- [**docs/membership-wire-v0-FROZEN.md**](docs/membership-wire-v0-FROZEN.md) — the membership wire format.
- [**lib-q-plonky**](../lib-q-plonky) — batch STARK, Keccak AIR, lookups, etc.

## License

Apache-2.0 — see [LICENSE](../LICENSE).
