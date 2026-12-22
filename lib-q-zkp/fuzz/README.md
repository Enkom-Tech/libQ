# lib-q-zkp fuzz targets

This directory is a **standalone** crate (excluded from the workspace root) for use with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).

## Setup

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Targets

| Target | Purpose |
|--------|---------|
| `zkp_verify_bytes` | Run both byte-only membership verifiers (`verify_membership_envelope`, `verify_membership_envelope_bb`) on arbitrary statement and envelope bytes (must return `false` on junk, never panic). |

## Example

```bash
cd lib-q-zkp/fuzz
cargo +nightly fuzz run zkp_verify_bytes -- -max_total_time=60 -timeout=10
```

On Windows, use the same commands from a shell where nightly and `cargo-fuzz` are available; linking uses the fuzzer runtime provided by `cargo-fuzz`.
