# lib-Q - Post-Quantum Cryptography Library

[![crates.io](https://img.shields.io/crates/v/lib-q)](https://crates.io/crates/lib-q)
[![docs.rs](https://img.shields.io/docsrs/lib-q)](https://docs.rs/lib-q)
[![npm](https://img.shields.io/npm/v/%40lib-q%2Fcore)](https://www.npmjs.com/package/@lib-q/core)
[![CI](https://github.com/Enkom-Tech/libQ/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Enkom-Tech/libQ/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/Enkom-Tech/libQ/blob/main/LICENSE)
[![Ask DeepWiki](https://raw.githubusercontent.com/Enkom-Tech/libQ/main/.github/badges/ask-deepwiki.svg)](https://deepwiki.com/Enkom-Tech/libQ)

lib-Q is a Rust workspace for post-quantum cryptography: key encapsulation, signatures, SHA-3 family hashes, AEAD, HPKE and STARK proofs. It also builds to WebAssembly.

Packages are on [crates.io](https://crates.io/crates/lib-q) (Rust) and [npm](https://www.npmjs.com/package/@lib-q/core) (`@lib-q/*`).

**State: 0.1.0-rc.1, a release candidate. There is no published third-party security audit. It is not ready for production.** Read [SECURITY.md](https://github.com/Enkom-Tech/libQ/blob/main/SECURITY.md) before you use it.

## Install

Cargo and npm do not pick a prerelease unless you name it.

```bash
cargo add lib-q@0.1.0-rc.1
npm install @lib-q/core@0.1.0-rc.1
```

The Rust crates need Rust 1.96 or newer.

## Example

Sign and verify with ML-DSA-65. The package is `lib-q`, the library name is `libq`.

```rust
use libq::{Algorithm, Result, create_signature_context};

fn main() -> Result<()> {
    let mut ctx = create_signature_context();
    let keys = ctx.generate_keypair(Algorithm::MlDsa65, None)?;

    let message = b"hello";
    let signature = ctx.sign(Algorithm::MlDsa65, keys.secret_key(), message, None)?;
    assert!(ctx.verify(Algorithm::MlDsa65, keys.public_key(), message, &signature)?);
    Ok(())
}
```

Default features give ML-DSA, the SHA-3 hashes and SLH-DSA with caller-supplied randomness. Turn on more with features such as `ml-kem`, `hqc`, `cb-kem`, `fn-dsa`, `slh-dsa-std`, `saturnin`, `romulus`, `tweak-aead`, `zkp` or `all-algorithms`.

## Cryptographic implementation

Each algorithm's standardization status is in [docs/security.md](https://github.com/Enkom-Tech/libQ/blob/main/docs/security.md). Implementing a standard is not a certification.

### Key encapsulation

- **ML-KEM** (FIPS 203): ML-KEM-512, -768, -1024.
- **HQC**: HQC-128, -192, -256. Selected by NIST; its FIPS draft is not yet published. See the [crate README](https://github.com/Enkom-Tech/libQ/blob/main/lib-q-hqc/README.md) for open items.
- **CB-KEM**: the Classic McEliece family. A NIST round-4 submission, not selected. Five parameter sets, each also as an `f` variant, chosen by crate features.

### Signatures

- **ML-DSA** (FIPS 204): ML-DSA-44, -65, -87 (security categories 2, 3, 5).
- **SLH-DSA** (FIPS 205): `lib-q-slh-dsa` has the six SHAKE parameter sets. The SHA-2 sets are not provided. `lib-q-sig` and `lib-q` offer only the three `f` sets, under legacy `Robust` names ([details](https://github.com/Enkom-Tech/libQ/blob/main/lib-q-slh-dsa/README.md)).
- **FN-DSA**: FN-DSA-512 and -1024. FIPS 206 is not yet published. Its [audit gate](https://github.com/Enkom-Tech/libQ/blob/main/lib-q-fn-dsa/SECURITY.md#fn-dsa-audit-gate) is not passed.
- **MAYO**: MAYO_2 from NIST's additional-signatures round 2. Experimental; in `lib-q-mayo` only.

### Hashes, AEAD, HPKE

- **Hashes and XOFs**: SHA-3, SHAKE, cSHAKE, KMAC, TupleHash, ParallelHash, KangarooTwelve.
- **Saturnin**: AEAD, block cipher, hash and stream modes. 256-bit keys and tags; the designers claim 224-bit classical and 112-bit quantum security. `lib-q-aead` has a misuse-resistant variant behind the `saturnin-siv` feature.
- **AEGIS-256** (RFC 10032): in `lib-q-aegis`, for peers with AES hardware.
- **Romulus** (N and M): 128-bit key, nonce and tag, about a 2^64 post-quantum margin. Use it only where that margin is acceptable ([details](https://github.com/Enkom-Tech/libQ/blob/main/lib-q-romulus/SECURITY.md)).
- **Tweak-AEAD** and a **SHAKE256 AEAD**, both over Keccak.
- None of these AEAD modes is NIST-approved.
- **HPKE**: follows RFC 9180 with post-quantum primitives only (ML-KEM, with Saturnin or SHAKE256 AEAD), in [`lib-q-hpke`](https://github.com/Enkom-Tech/libQ/blob/main/lib-q-hpke/README.md).

### Zero-knowledge proofs

`lib-q-zkp` is a transparent STARK stack. `StarkProver` with `default_config` proves computational integrity and is **not** zero-knowledge. The hiding provers (unlinkable set membership, credentials) and `lib-q-transcript` are **experimental research: not proven, not audited, no cryptographer sign-off**. See [docs/zkp-implementation.md](https://github.com/Enkom-Tech/libQ/blob/main/docs/zkp-implementation.md).

## Security model

- Public-key cryptography is post-quantum only: no RSA or elliptic curves. No SHA-2 in the library.
- With default features, the KEM and signature crates wipe secret keys when they drop them, and the secret key types of `lib-q-core` have no `Debug` output and no serde serialization. Wiping is best effort: small stack temporaries and values returned by value are not cleared. The WASM bindings hand keys to JavaScript.
- Sensitive code paths are written to run in constant time. This has not been independently verified on any target.
- No side-channel certification is claimed.

Reporting, supported versions and limits are in [SECURITY.md](https://github.com/Enkom-Tech/libQ/blob/main/SECURITY.md).

## Crates

Published on crates.io by [`cd.yml`](https://github.com/Enkom-Tech/libQ/blob/main/.github/workflows/cd.yml):

| Area | Crates |
|------|--------|
| Umbrella and core | `lib-q`, `lib-q-core`, `lib-q-types`, `lib-q-utils`, `lib-q-random`, `lib-q-platform`, `lib-q-intrinsics` |
| Hashes and password KDF | `lib-q-hash`, `lib-q-sha3`, `lib-q-keccak`, `lib-q-keccak-digest`, `lib-q-k12`, `lib-q-pwhash` |
| KEM | `lib-q-kem`, `lib-q-ml-kem`, `lib-q-cb-kem`, `lib-q-hqc`, `lib-q-hqc-traits` |
| Signatures | `lib-q-sig`, `lib-q-ml-dsa`, `lib-q-ring`, `lib-q-slh-dsa`, `lib-q-mayo`, `lib-q-fn-dsa` and its parts `lib-q-fn-dsa-{alg,comm,kgen,sign,vrfy}` |
| AEAD and HPKE | `lib-q-aead`, `lib-q-saturnin`, `lib-q-aegis`, `lib-q-romulus`, `lib-q-tweak-aead`, `lib-q-hpke` |
| Provisional or research, not NIST standards | `lib-q-mac`, `lib-q-dkg`, `lib-q-threshold-kem-lattice`, `lib-q-threshold-raccoon`, `lib-q-blind-token`, `lib-q-blind-pcs`, `lib-q-prf` |
| Proofs | `lib-q-zkp`, `lib-q-transcript`, `lib-q-poseidon` |
| STARK | `lib-q-stark`, `lib-q-stark-{air,baby-bear,challenger,commit,dft,field,field-testing,fri,interpolation,matrix,mds,merkle,mersenne31,monty31,rayon,sha3-256,shake128,shake256,symmetric,util}` |
| Plonky3-derived | `lib-q-plonky`, `lib-q-plonky-{batch-stark,keccak-air,lookup,multilinear-util,uni-stark}` |
| Tooling | `lib-q-sca-test` (statistical leakage screening, not a certification) |

Other members of the [workspace](https://github.com/Enkom-Tech/libQ/blob/main/Cargo.toml) are not published on crates.io.

## npm packages

The release publishes 26 `@lib-q/*` packages: 24 WASM bundles, plus `@lib-q/types` (TypeScript types) and `@lib-q/jose`.

| Area | Packages (`@lib-q/…`) |
|------|----------|
| Umbrella | `core` |
| KEM | `kem`, `ml-kem`, `hqc`, `cb-kem` (one parameter set per build) |
| Signatures | `sig` (ML-DSA), `ml-dsa` (ML-DSA-65), `slh-dsa`, `fn-dsa`, `jose` (Node: ML-DSA-65 JWS and OpenID Connect ID token verification) |
| Hashes, AEAD, HPKE | `hash`, `aead` (Saturnin, Romulus), `hpke` |
| Support | `types`, `utils`, `random`, `ring`, `poseidon`, `prf` |
| Proofs (no prove or verify from JavaScript) | `stark`, `plonky` |
| Provisional or research | `dkg`, `threshold-kem-lattice`, `threshold-raccoon`, `mac`, `blind-pcs` |

See the [JavaScript API](https://github.com/Enkom-Tech/libQ/blob/main/docs/npm-wasm-api.md), [npm coverage](https://github.com/Enkom-Tech/libQ/blob/main/docs/npm-coverage.md) and the [browser demo](https://github.com/Enkom-Tech/libQ/tree/main/examples/wasm-browser-demo).

## no_std, embedded, and WebAssembly

- **no_std**: without default features, the code of `lib-q` itself is `no_std`, but some of its dependencies still enable `std`. For a `no_std` + `alloc` build, depend on the crates you need (`lib-q-core`, `lib-q-kem`, `lib-q-ml-dsa`, …) with `--no-default-features` and their `alloc` and algorithm features. CI checks `no_std` builds of selected crates.
- **WebAssembly**: CI runs `cargo check --workspace --exclude lib-q-examples --exclude lib-q-sca-test --target wasm32-unknown-unknown`. Set `CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS` to `--cfg getrandom_backend="wasm_js" -C panic=abort`. See [docs/wasm-compilation.md](https://github.com/Enkom-Tech/libQ/blob/main/docs/wasm-compilation.md), [scripts/build-wasm.ps1](https://github.com/Enkom-Tech/libQ/blob/main/scripts/build-wasm.ps1) and [scripts/security-check.ps1](https://github.com/Enkom-Tech/libQ/blob/main/scripts/security-check.ps1).

## Documentation

- [Security policy](https://github.com/Enkom-Tech/libQ/blob/main/SECURITY.md)
- [Security model (technical)](https://github.com/Enkom-Tech/libQ/blob/main/docs/security.md)
- [Changelog](https://github.com/Enkom-Tech/libQ/blob/main/CHANGELOG.md)
- [Roadmap](https://github.com/Enkom-Tech/libQ/blob/main/ROADMAP.md)
- [API design](https://github.com/Enkom-Tech/libQ/blob/main/docs/api-design.md)
- [HPKE architecture](https://github.com/Enkom-Tech/libQ/blob/main/docs/hpke-architecture.md)
- [Memory architecture](https://github.com/Enkom-Tech/libQ/blob/main/docs/memory-architecture.md)
- [Interoperability](https://github.com/Enkom-Tech/libQ/blob/main/docs/interoperability.md)
- [Entropy validation](https://github.com/Enkom-Tech/libQ/blob/main/docs/entropy-validation.md)
- [Test coverage](https://github.com/Enkom-Tech/libQ/blob/main/docs/test-coverage.md)

## Contributing and license

See [CONTRIBUTING.md](https://github.com/Enkom-Tech/libQ/blob/main/CONTRIBUTING.md). Apache 2.0, see [LICENSE](https://github.com/Enkom-Tech/libQ/blob/main/LICENSE).
