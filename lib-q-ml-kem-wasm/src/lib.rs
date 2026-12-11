//! `wasm-pack` shell for [`lib_q_ml_kem`]: the `cdylib` behind the `@lib-q/ml-kem` npm package.
//!
//! `lib-q-ml-kem` is a plain `rlib` so it builds and tests `no_std` + `alloc` on every target; a
//! `cdylib` there would force `std` on every native build. This crate carries the `cdylib` and
//! re-exports the `#[wasm_bindgen]` surface from `lib_q_ml_kem::wasm` (feature `wasm`). It has no
//! code of its own, and it links `std` on purpose: a `cdylib` is a final artifact and needs std's
//! allocator and panic runtime.

#[cfg(feature = "wasm")]
pub use lib_q_ml_kem::wasm::*;
