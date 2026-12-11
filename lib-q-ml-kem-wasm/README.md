# lib-q-ml-kem-wasm

`wasm-pack` shell for [`lib-q-ml-kem`](../lib-q-ml-kem): the `cdylib` behind the `@lib-q/ml-kem`
npm package. It re-exports `lib_q_ml_kem::wasm` and has no code of its own.

`lib-q-ml-kem` is a plain `rlib` so that it builds and tests `no_std` + `alloc` on every target
(`cargo test -p lib-q-ml-kem --no-default-features`, `thumbv7em-none-eabihf`,
`wasm32-unknown-unknown`). Rust consumers depend on `lib-q-ml-kem`; this crate is not published to
crates.io.

```sh
cd lib-q-ml-kem-wasm
wasm-pack build --target web --release -- --features wasm
```
