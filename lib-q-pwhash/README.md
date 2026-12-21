# lib-q-pwhash

**TSMH-1**: a memory-hard password KDF that keeps Argon2id's memory layout, passes, slices and
reference-index mapping ([RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) section 3) and replaces
every BLAKE2b use with **TurboSHAKE256** ([RFC 9861](https://www.rfc-editor.org/rfc/rfc9861)), so a
password KDF needs nothing outside lib-Q's Keccak suite.

It is **not** Argon2id and does not produce Argon2id outputs. The specification and its rationale
are in `docs/adr/tsmh-1-memory-hard-password-kdf.md`.

```rust
use lib_q_pwhash::{DeviceClass, Header, derive};

let salt = [0x5A; 16]; // unique per record, from a CSPRNG
let header = Header::new(DeviceClass::Phone.params(), &salt).unwrap();
let stored = header.encode(); // keep next to whatever the key protects

// On unlock: decode fails closed (unknown id, bad length, costs out of range,
// below the record floor, or above this device's ceiling).
let header = Header::decode(&stored, &DeviceClass::Phone.ceiling()).unwrap();
let mut key = [0u8; 32];
header.derive(b"password", b"", b"example.unlock.v1", &mut key).unwrap();
if header.needs_rehash(&DeviceClass::Phone.params()) {
    // re-derive under the new preset and store the new header
}
```

- `no_std` with `alloc`, `#![forbid(unsafe_code)]`, deterministic on every target.
- Inputs: password, 16..=64-byte salt, optional 0..=64-byte secret, a non-empty context label
  (1..=255 bytes) naming the consumer, and an output of 16..=1024 bytes.
- Every rejection is a typed `Error`; nothing is clamped and nothing falls back to weaker costs.
- Working memory is zeroized on drop, and so is every TurboSHAKE state and buffer: the crate
  requires `lib-q-sha3`'s `zeroize` feature and does not compile without it.

Like Argon2id, the second half of pass 0 and all later passes use data-dependent addressing, so the
memory access pattern depends on the password there; the first half of pass 0 does not.

## Tests

- `tests/kat.rs`: known answers produced by the independent Python reference
  `reference/tsmh1_ref.py` (its TurboSHAKE256 is checked against four vectors first).
- `reference/argon2id_layout_check.py`: swaps Argon2id's primitives into the unchanged reference
  and reproduces the RFC 9106 section 5.3 tag, showing the memory graph is Argon2id's.
- `tests/typed_errors.rs`: every typed error, header round trip, rehash ratchet, input binding.
- `benches/calibration.rs`: one derivation per device-class preset.
