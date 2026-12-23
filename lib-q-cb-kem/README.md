# lib-q-cb-kem (Classic McEliece–family CB-KEM)

This directory is the **`lib-q-cb-kem`** workspace crate (see `Cargo.toml`). It vendors/adapts the **classic-mceliece-rust**-style implementation below for use behind the **`cb-kem`** feature of [**lib-q-kem**](../lib-q-kem). In `Cargo.toml`, depend on `lib-q-cb-kem`, not the crates.io name shown in the historical sections of this file.

---

## Upstream-oriented documentation (Classic McEliece)

This is a pure-rust safe-rust implementation of the Classic McEliece post-quantum scheme.

* Classic McEliece is a code-based key encapsulation mechanism (KEM)
* The implementation is based on the Classic McEliece reference implementation of [NIST round 4](https://csrc.nist.gov/Projects/post-quantum-cryptography/round-4-submissions)
* The implementation does not utilize any concurrency techniques (SIMD/threading/…, except maybe auto-vectorization on your CPU)
* It depends on `sha3` as SHA-3 implementation and `aes` as AES block cipher (used as RNG) implementation
* It passes the 100 testcases of the C reference implementation
* It implements all 10 variants of the Classic McEliece KEM
* The implementation takes between 100 milliseconds (`mceliece348864`) and 500 milliseconds (`mceliece8192128f`) to run on a modern computer
* The implementation is constant-time on software instruction level. This is a *timing* property (no secret-dependent branches). It does **not** imply resistance to physical power/EM analysis — see [Side-channel scope: Berlekamp-Massey power/EM attack](#side-channel-scope-berlekamp-massey-powerem-attack) below.
* The random number generator is based on AES256 in counter mode
* First described in 1978, the cryptographic scheme has a rich history in security analysis. Its large public key size, however, often limits adoption.

The 10 variants have the following designated identifiers:

* `mceliece348864`
* `mceliece348864f`
* `mceliece460896`
* `mceliece460896f`
* `mceliece6688128`
* `mceliece6688128f`
* `mceliece6960119`
* `mceliece6960119f`
* `mceliece8192128`
* `mceliece8192128f`

## Who should use it?

Anyone, how wants to use Classic McEliece to negotiate a key between two parties.

### Which parameter set should I use?

See [`SECURITY.md`](SECURITY.md#parameter-set-security-margin-and-long-term-recommendation-eprint-20261512-nist-ir-8545)
for parameter-margin and standardization-scope notes: NIST's independent estimates place
`mceliece460896`/`f` below its claimed Category 3 (still >= Category 2); the 2026 ISO
standardization excludes `mceliece348864`; the Classic McEliece team recommends
`mceliece6688128`/`f` or `mceliece6960119`/`f` for long-term security. `SECURITY.md` also
covers [multi-instance security and key rotation](SECURITY.md#multi-instance-security-and-key-rotation-eprint-2026517)
for the "distribute one public key, reuse it for many encapsulations" pattern recommended below.

## How does one use it storing keys on the heap (default feature `alloc`)?

Add this to your `Cargo.toml`:
```toml
[dependencies]
lib-q-cb-kem = { version = "0.1.0-rc.1", path = "../lib-q-cb-kem" }  # from workspace root
```

To use a specific Classic McEliece variant, you need to import it with the corresponding feature flag:

```toml
[dependencies]
lib-q-cb-kem = { version = "0.1.0-rc.1", features = ["mceliece6960119"] }
```

Assuming this dependency, the simplest and most ergonomic way of using the library
is with heap allocated keys and the `*_boxed` KEM step functions. First, we import them:

```rust
#[cfg(feature = "alloc")]
use lib_q_cb_kem::{keypair_boxed, encapsulate_boxed, decapsulate_boxed};
```

Followingly, we run the KEM and provide generated keys accordingly.
Here, we consider an example where we run it in a separate thread (be aware that the example also depends on the rand crate):

```rust
#[cfg(feature = "alloc")] {
  use lib_q_cb_kem::{keypair_boxed, encapsulate_boxed, decapsulate_boxed};

  fn run_kem() {
    let mut rng = lib_q_cb_kem::LibQRng::new();

    // Alice computes the keypair
    let (public_key, secret_key) = keypair_boxed(&mut rng);

    // Send `secret_key` over to Bob.
    // Bob computes the shared secret and a ciphertext
    let (ciphertext, shared_secret_bob) = encapsulate_boxed(&public_key, &mut rng);

    // Send `ciphertext` back to Alice.
    // Alice decapsulates the ciphertext...
    let shared_secret_alice = decapsulate_boxed(&ciphertext, &secret_key);

    // ... and ends up with the same key material as Bob.
    assert_eq!(shared_secret_bob.as_array(), shared_secret_alice.as_array());
  }

  fn main() {
    std::thread::Builder::new()
      // This library needs quite a lot of stack space to work
      .stack_size(2 * 1024 * 1024)
      .spawn(run_kem)
      .unwrap()
      .join()
      .unwrap();
  }
}
```

Pay attention that public keys in Classic McEliece are huge (between 255 KB and 1.3 MB). As a result, running the algorithm requires a lot of memory. You need to consider where you store it. In case of this API, the advantages are …

* you don't need to handle the memory manually
* on Windows, the call to `keypair` uses more stack than is available by default. Such stack size limitations can be avoided with the heap-allocation API (see Windows remark below).

## How does one use it storing keys on the stack (disabled feature `alloc`)?

The other option is that you exclude the heap-allocation API and use the provided stack-allocation API. Its advantages are:

* stack allocation also works in a `no_std` environment.
* on some microcontroller platforms, a heap is not available.
* stack (de-)allocation in general is faster than heap (de-)allocation

Thus, in this section we want to show you how to use this API without the heap. For this, you need to disable feature `alloc` which is enabled per default (this line removes the default features `std` and `alloc`, keeps `zeroize` and selects a parameter set):

```toml
lib-q-cb-kem = { version = "0.1.0-rc.1", default-features = false, features = ["zeroize", "cbkem348864"] }
```

How does one use the API then (be aware that the example also depends on the rand crate)?

```rust,no_run
use lib_q_cb_kem::{keypair, encapsulate, decapsulate};
use lib_q_cb_kem::{CRYPTO_BYTES, CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES};

fn main() {
  let mut rng = lib_q_cb_kem::LibQRng::new();

  // Please mind that `public_key_buf` is very large.
  let mut public_key_buf = [0u8; CRYPTO_PUBLICKEYBYTES];
  let mut secret_key_buf = [0u8; CRYPTO_SECRETKEYBYTES];
  let (public_key, secret_key) = keypair(&mut public_key_buf, &mut secret_key_buf, &mut rng);

  let mut shared_secret_bob_buf = [0u8; CRYPTO_BYTES];
  let (ciphertext, shared_secret_bob) = encapsulate(&public_key, &mut shared_secret_bob_buf, &mut rng);

  let mut shared_secret_alice_buf = [0u8; CRYPTO_BYTES];
  let shared_secret_alice = decapsulate(&ciphertext, &secret_key, &mut shared_secret_alice_buf);

  assert_eq!(shared_secret_bob.as_array(), shared_secret_alice.as_array());
}
```

Here, you can see how the keys are allocated explicitly.

#### A remark on Windows

If you want your program to be portable with stack allocation and not unexpectedly crash, you should probably run the entire key exchange in a dedicated thread with a large enough stack size. This code snippet shows the idea:

```rust,no_run
std::thread::Builder::new()
    .stack_size(4 * 1024 * 1024)
    .spawn(|| {/* Run the KEM here */})
    .unwrap();
```

### libQ Integration

This crate is integrated with the libQ cryptography library as its Classic McEliece–family KEM
path (behind the `cb-kem` feature of `lib-q-kem`). Its test suite validates functional correctness
against the reference KATs (see above). See [Side-channel scope: Berlekamp-Massey power/EM
attack](#side-channel-scope-berlekamp-massey-powerem-attack) for a documented physical side-channel
limitation of the decoder that this validation does not cover.

### Side-channel scope: Berlekamp-Massey power/EM attack

`decrypt` (`src/decrypt.rs`) decodes using the Berlekamp–Massey (BM) algorithm (`src/bm.rs`), a
direct port of the Classic McEliece NIST round-4 reference decoder. A power/electromagnetic (EM)
side-channel key-recovery attack against exactly this decoder was published in 2025:

> Andrei Alexei, Marios Omar Choudary, Vlad-Florin Drăgoi. *Key-Recovery Side-Channel Attack on the
> Berlekamp-Massey Decoding Algorithm in the Classic McEliece KEM.* IACR ePrint 2025/2043,
> <https://eprint.iacr.org/2025/2043>.

**What it recovers, and how.** With a chosen ciphertext whose underlying error vector has Hamming
weight 1, the decapsulation syndrome is `s = (g(αᵢ)⁻²·αᵢʲ)` for a single secret Goppa support
element `αᵢ`. The BM discrepancy loop then evaluates `d ^= gf_mul(C[i], s[N - i])` with `C[i] = αᵢ`
held **fixed** across `2t − 2` iterations. Each `gf_mul` (`src/gf.rs`) does `GFBITS` conditional
word-multiplications of that fixed secret operand (`GFBITS = 12` for `mceliece348864`, `13` for the
other parameter sets) — the paper's Listing 3 — and a profiled *template attack* on the power trace
turns that repeated multiplication into `αᵢ`. The paper recovers the **entire** secret support of
`mceliece348864` with a *single trace per coefficient* in under 50 s on an ARM Cortex-M4
(ChipWhisperer-Lite); Kirshanova–May "Breaking Goppa with hints" then recovers `g(x)` in under a
minute — i.e. a full private-key break.

**This crate is affected.** `src/bm.rs::bm` and `src/gf.rs::gf_mul` reproduce the reference
structure the attack targets. The leak is a property of the algorithm and its data flow, not a bug
introduced by this port, and it is present for every parameter set (only the per-multiply count
`GFBITS` differs).

**What does _not_ mitigate it:**

* *Instruction-level constant time* — the property claimed at the top of this README. BM is already
  branchless; this attack is on data-dependent **power/EM**, not on timing, so constant-time is
  orthogonal to it.
* *Implicit rejection / the FO re-encryption check.* `decrypt` runs `synd → bm`
  (`src/decrypt.rs:51-53`) **before** the decoding-consistency / weight check
  (`src/decrypt.rs:66-78`) and before decapsulation's re-encryption comparison. BM has already
  processed the attacker's ciphertext — and leaked — by the time any ciphertext is rejected.
* *Codeword masking* (adding a codeword to the ciphertext before decoding). The paper observes that
  `H_priv·(v ⊕ c)ᵀ = H_priv·vᵀ` because `H_priv·cᵀ = 0`, so the syndrome is unchanged and "our
  attack still holds".
* *Rejecting low-weight ciphertexts.* A weight-1 check is cheap, but the paper extends the attack to
  weight-2 (and higher) plaintexts, where an exhaustive check is prohibitive — ≈6.08 million
  comparisons for weight 2 at `n = 3488`, and >7×10⁹ for weight 3 — so the attack "remains effective
  against current state-of-the-art countermeasures".

The authors' own assessment: *"The vulnerability that we identify in the BM is unavoidable in the
current implementation, and no practical means of mitigating it exist as of now without incurring
undesirable overhead."* Suggested (non-trivial, higher-overhead) directions are a different decoder
(Patterson, or Bernstein's interpolation method) or a masked BM variant.

**Scope / status in this repo.** This is a *physical-adversary* attack: it requires local power/EM
measurement of the device performing decapsulation with a fixed, repeatedly-used McEliece private
key. It does **not** apply to a purely remote/network adversary, and it is not a timing attack.
`lib-q-cb-kem` is deliberately **not** a target of the workspace side-channel self-certification
harness (`docs/sca-self-certification.md`), which screens *timing*/TVLA on the hardened
`lib-q-ml-kem`, `lib-q-ml-dsa` and `lib-q-hqc` paths only; **no power/EM
hardening is claimed for this crate.** If your threat model includes an attacker with physical
access to the decapsulating device and a long-term private key, treat BM decoding here as
unprotected against key extraction.

See [`SECURITY.md`](SECURITY.md) for standardization status and tracked structural
cryptanalysis — in particular IACR ePrint 2026/1630 (2026), a provable classical
*quasipolynomial-time public-key distinguisher* against Goppa–McEliece (a distinguisher,
**not** a message- or key-recovery attack, and not yet practical) whose concrete estimates
fall below generic decoding for every Classic McEliece parameter set. `SECURITY.md` also lists
[further physical side-channel and fault-injection literature](SECURITY.md#further-physical-side-channel-and-fault-injection-literature-not-verified-against-this-code)
(Guo/Johansson/Johansson TCHES 2022; Cayrel et al.; Pircher et al.) beyond the BM attack above —
cited from a survey, not independently verified against this crate's code the way the BM entry
above was.

### Feature zeroize: Clear out secrets from memory

If the `zeroize` feature is enabled (it is by default), all key types that contain anything secret
implements `Zeroize` and `ZeroizeOnDrop`. This makes them clear their memory when they go out of
scope, and lowers the risk of secret key material leaking in one way or another.

Please mind that this of course makes any buffers you pass into the library useless for reading
out the key from. Instead of trying to fetch the key material from the buffers you pass in,
get it from the `as_array` method.

```rust
#[cfg(not(windows))] {
    use lib_q_cb_kem::keypair;
    use lib_q_cb_kem::{CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES};

    let mut rng = lib_q_cb_kem::LibQRng::new();

    let mut pk_buf = [0u8; CRYPTO_PUBLICKEYBYTES];
    // Initialize to non-zero to show that it has been set to zero by the drop later
    let mut sk_buf = [255u8; CRYPTO_SECRETKEYBYTES];

    // This is the WRONG way of accessing your keys. The buffer will
    // be cleared once the `PrivateKey` returned from `keypair` goes out of scope.
    // You should not rely on that array for anything except providing a temporary storage
    // location to this library.
    #[cfg(feature = "zeroize")]
    {
        let (_, secret_key) = keypair(&mut pk_buf, &mut sk_buf, &mut rng);
        drop(secret_key);
        // Ouch! The array only has zeroes now.
        assert_eq!(sk_buf, [0; CRYPTO_SECRETKEYBYTES]);
    }

    // Correct way of getting the secret key bytes if you do need them. However,
    // if you want the secrets to stay secret, you should try to not read them out of their
    // storage at all
    {
        let (_, secret_key) = keypair(&mut pk_buf, &mut sk_buf, &mut rng);
        assert_ne!(secret_key.as_array(), &[0; CRYPTO_SECRETKEYBYTES]);
    }
}
```

With `default-features = false`, enable `zeroize` yourself: without it no key type is cleared on drop.

## How does one run it?

This library comes with one example:

```bash
$ cargo run --example basic
```

The output annotates messages with Alice/Bob to illustrate which data is processed by which party.

### KAT (Known Answer Test) harness

`tests/katkem.rs` implements the classic request/response file structure which is part of
the NIST PQC framework, for the `cbkem348864` parameter set:

```bash
$ cargo test --release --features "cbkem348864,nist-aes-rng,alloc,std" --package lib-q-cb-kem --test katkem
```

or via the convenience wrapper `tests/katkem.sh`. Only `cbkem348864` is wired up today; the
other 9 parameter sets are not yet covered (see `tests/katkem.sh` for why, and how to extend
it). Note this currently checks internal determinism/self-consistency, not agreement with an
independently-sourced official vector file — see the module docs at the top of
`tests/katkem.rs` for exactly what is and isn't verified, and how to plug in a genuine vector
file (`CBKEM348864_KAT_RSP`) once one is obtained, via the `--ignored official_kat_348864` test.

## How fast is it?

All data uses clock cycles as unit (the smaller the better).
The rust implementation v2.0.0 yielded the following runtime results:

<table>
  <thead>
    <tr><td></td><td>complete KEM</td><td>keypair</td><td>enc</td><td>dec</td></tr>
  </thead><tbody>
    <tr><td>mceliece348864</td><td>460,062,191</td><td>439,682,143</td><td>222,424</td><td>42,046,357</td></tr>
    <tr><td>mceliece348864f</td><td>244,943,900</td><td>203,564,820</td><td>215,971</td><td>41,648,773</td></tr>
    <tr><td>mceliece460896</td><td>1,326,425,784</td><td>1,434,864,061</td><td>487,522</td><td>111,547,716</td></tr>
    <tr><td>mceliece460896f</td><td>789,636,856</td><td>652,117,200</td><td>553,301</td><td>106,521,703</td></tr>
    <tr><td>mceliece6688128</td><td>3,188,205,266</td><td>2,596,052,574</td><td>785,763</td><td>202,774,928</td></tr>
    <tr><td>mceliece6688128f</td><td>1,236,809,020</td><td>1,059,087,715</td><td>826,899</td><td>203,907,226</td></tr>
    <tr><td>mceliece6960119</td><td>2,639,852,573</td><td>2,532,146,126</td><td>3,864,285</td><td>203,959,009</td></tr>
    <tr><td>mceliece6960119f</td><td>1,165,079,187</td><td>965,134,546</td><td>3,416,795</td><td>197,089,546</td></tr>
    <tr><td>mceliece8192128</td><td>3,129,183,262</td><td>2,754,933,130</td><td>965,822</td><td>247,083,745</td></tr>
    <tr><td>mceliece8192128f</td><td>1,342,438,451</td><td>1,150,297,595</td><td>1,068,317</td><td>242,545,160</td></tr>
  </tbody>
</table>

The C reference implementation yielded the following runtime results:

<table>
  <thead>
    <tr><td></td><td>complete KEM</td><td>keypair</td><td>enc</td><td>dec</td></tr>
  </thead><tbody>
    <tr><td>mceliece348864</td><td>434,103,000</td><td>437,187,000</td><td>187,557</td><td>73,801,300</td></tr>
    <tr><td>mceliece348864f</td><td>252,423,000</td><td>180,235,000</td><td>189,522</td><td>73,668,000</td></tr>
    <tr><td>mceliece460896</td><td>760,993,000</td><td>894,497,000</td><td>298,041</td><td>154,507,000</td></tr>
    <tr><td>mceliece460896f</td><td>606,225,000</td><td>44,906,000</td><td>297,743</td><td>154,013,000</td></tr>
    <tr><td>mceliece6688128</td><td>1,568,900,000</td><td>1,780,660,000</td><td>425,504</td><td>29,575,000</td></tr>
    <tr><td>mceliece6688128f</td><td>109,471,000</td><td>760,298,000</td><td>414,358</td><td>298,173,000</td></tr>
    <tr><td>mceliece6960119</td><td>3,405,730,000</td><td>1,694,410,000</td><td>840,598</td><td>287,154,000</td></tr>
    <tr><td>mceliece6960119f</td><td>1,311,130,000</td><td>942,987,000</td><td>984,660</td><td>303,543,000</td></tr>
    <tr><td>mceliece8192128</td><td>1,635,550,000</td><td>760,619,000</td><td>428,112</td><td>361,999,000</td></tr>
    <tr><td>mceliece8192128f</td><td>1,772,530,000</td><td>1,222,720,000</td><td>534,503</td><td>392,729,000</td></tr>
  </tbody>
</table>

The tests were done on a Lenovo Thinkpad x260 (Intel Core i5-6200U CPU @ 2.30GHz). In the case of rust, [criterion 0.3.5](https://crates.io/crates/criterion) has been used as given in `benches/` and in case of C, Google's [benchmark](https://github.com/google/benchmark/blob/v1.6.1/docs/perf_counters.md) with PFM support and disabled CPU frequency scaling. You can run the benchmark suite yourself with the `bench` subcommand and optionally some variant feature flag:

```bash
$ cargo bench --features mceliece348864
```

For optimal benchmark results you can run the rust benchmarks with CPU optimization using `RUSTFLAGS="-C target-cpu=native"`, setting the cargo bench optimization profile to `opt-level = 3` and set link time optimizations to `lto = "fat"`. For further insight into the cargo bench settings refer to the official [cargo bench profile](https://doc.rust-lang.org/cargo/reference/profiles.html) documentation.

## Is it correct?

Yes, besides passing unittests (derived from the C implementation), the generated KAT KEM test files have equivalent MD5 hashes. Namely …

<table>
  <thead>
    <tr><td>variant</td><td>expected MD5 hash</td></tr>
  </thead><tbody>
    <tr><td>mceliece348864</td><td><code>f932d4f75d1a788ad58e7d20af8defe9</code></td></tr>
    <tr><td>mceliece348864f</td><td><code>70e10264d735abe77a509d853bfc6f6d</code></td></tr>
    <tr><td>mceliece460896</td><td><code>7d2d60f492a8e74a33696a0616f61746</code></td></tr>
    <tr><td>mceliece460896f</td><td><code>5ce8c2ecbb8c94082b475ff090f457c4</code></td></tr>
    <tr><td>mceliece6688128</td><td><code>e7ad02c431ac9019820b7ce96654b240</code></td></tr>
    <tr><td>mceliece6688128f</td><td><code>39984724cdabb810cdc76ade08a9bf52</code></td></tr>
    <tr><td>mceliece6960119</td><td><code>819e4a4748f201e47d70f28f5b639303</code></td></tr>
    <tr><td>mceliece6960119f</td><td><code>59426af22ec3a5e5dddc0969782832a6</code></td></tr>
    <tr><td>mceliece8192128</td><td><code>9dc71f8a9f8a6492e2b7c341b8a0801b</code></td></tr>
    <tr><td>mceliece8192128f</td><td><code>8022c8ffd8d938e56840261c91d1e59a</code></td></tr>
  </tbody>
</table>


