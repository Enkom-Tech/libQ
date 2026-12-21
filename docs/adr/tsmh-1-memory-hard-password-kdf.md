# ADR (number pending): TSMH-1, a memory-hard password KDF with Argon2id's layout over TurboSHAKE256

## Status

Proposed. New cryptography: needs an independent cryptographic review and the maintainers' RED
sign-off before any consumer adopts it.

Number: not yet assigned. This repository is not yet configured in the shared ADR number
sequence, so no number could be reserved. The file is renamed to `NNN-...` when one is.

## Context

Products built on lib-Q need a slow, memory-hard function for passwords and PINs: unlocking a local
key store, wrapping a recovery envelope, deriving a master key from a passphrase. The design they
were built against used Argon2id (RFC 9106). Argon2id is built on BLAKE2b: `H0` and the
variable-length hash `H'` are BLAKE2b, and the compression function `G` is a BLAKE2b round
function. BLAKE2b is not one of lib-Q's primitives, and lib-Q's symmetric suite is all Keccak
(SHA-3, SHAKE, TurboSHAKE, KangarooTwelve, KMAC). Making an exception for one hash used in one
place would put a second, unrelated permutation into every product that needs a password KDF.

The decision taken was to keep Argon2id's shape and change its core: the memory layout, passes,
slices, synchronisation points and reference-index mapping that give Argon2id its memory hardness
and its side-channel compromise stay exactly as RFC 9106 specifies them. Each BLAKE2b use is
replaced with TurboSHAKE256 (RFC 9861, `Keccak-p[1600, 12]`), the primitive under lib-Q's
KangarooTwelve, already in `lib-q-sha3`.

## Decision

The construction is called **TSMH-1** (TurboSHAKE memory-hard, version 1). It is implemented in the
new crate `lib-q-pwhash`. Its outputs are not Argon2id outputs, and nothing in it is compatible with
Argon2id hashes. Consumers adopt it as a hard cutover; no consumer has shipped an Argon2id record.

### Notation

- `TS(D, M, L)`: TurboSHAKE256 over message `M` with domain byte `D`, `L` output bytes.
- `LE32(x)`, `LE64(x)`: `x` as 4 or 8 little-endian bytes. `||` is concatenation.
- A block is 1024 bytes, read as 128 little-endian 64-bit words. `^` is XOR on blocks.

### Domain bytes

Each role has its own TurboSHAKE256 domain byte. None collides with a byte used elsewhere in lib-Q
(`0x06`, `0x07`, `0x0B` by KangarooTwelve; `0x1F` by the TurboSHAKE default; `0x41`):

| Role                               | Byte   |
|------------------------------------|--------|
| `H0`, hash of parameters and inputs | `0x50` |
| first two blocks of each lane      | `0x51` |
| compression `G`                    | `0x52` |
| data-independent address blocks    | `0x53` |
| final tag                          | `0x54` |

### Inputs and parameters

| Input       | Range                        | Notes                                              |
|-------------|------------------------------|----------------------------------------------------|
| password `P` | 0..=2^32-1 bytes             |                                                    |
| salt `S`    | 16..=64 bytes                | unique per record                                  |
| secret `K`  | 0..=64 bytes                 | optional pepper, e.g. a device-bound key           |
| context `X` | 1..=255 bytes, required      | names the consumer and purpose (domain separation) |
| output `T`  | 16..=1024 bytes              | the length is bound into `H0` and the tag          |
| lanes `p`   | 1..=16                       |                                                    |
| passes `t`  | 1..=32                       |                                                    |
| memory `m`  | 8p..=4194304 KiB (4 GiB)     | rounded down to a multiple of `4p` blocks          |

The algorithm id is `ALG = 0x01`.

### Computation

1. `H0 = TS(0x50, LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(ALG) || LE32(|P|) || P ||
   LE32(|S|) || S || LE32(|K|) || K || LE32(|X|) || X, 64)`. This is Argon2's field order. Argon2's
   version and type fields are replaced by `ALG`.
2. Geometry, as in Argon2: `m' = floor(m / 4p) * 4p` blocks, lane length `q = m' / p`, segment
   length `q / 4`, four slices per pass.
3. For each lane `i`: `B[i][0] = TS(0x51, H0 || LE32(0) || LE32(i), 1024)` and
   `B[i][1] = TS(0x51, H0 || LE32(1) || LE32(i), 1024)`.
4. Compression: `G(X, Y) = TS(0x52, X ^ Y, 1024) ^ X ^ Y`. Argon2's feed-forward of `R = X ^ Y` is
   kept. It is not needed for one-wayness, because TurboSHAKE is not a permutation, but it costs
   nothing and keeps the structure identical.
5. The fill follows RFC 9106 section 3.4 exactly: for pass `r`, slice `s`, lane `l`, the segment's
   blocks are `B[l][j] = G(B[l][j-1], B[l'][z])`. From the second pass on, the old block is XORed
   in, as in Argon2 version 0x13. The first segment of pass 0 starts at index 2.
6. The reference block `(l', z)` comes from a 64-bit value `J`, with `J1 = J mod 2^32` and
   `J2 = J >> 32`. The mapping from `J` to `(l', z)` is RFC 9106 section 3.4.1.2, unchanged: the
   lane is `l' = J2 mod p`, or the current lane in the first slice of pass 0. The reference area is
   the same, and so is `x = J1^2 >> 32`, `y = (|W| * x) >> 32`, `z = start + |W| - 1 - y`
   `mod q`.
7. Hybrid addressing, as in Argon2id: in pass 0, slices 0 and 1, `J` is data-independent. The
   address block for counter `c` (starting at 1, incremented before each block, one block per 128
   indices) is `TS(0x53, LE64(r) || LE64(l) || LE64(s) || LE64(m') || LE64(t) || LE64(ALG) ||
   LE64(c), 1024)`, and `J` is its word `idx mod 128`. Elsewhere `J` is the first word of
   `B[l][j-1]`.
8. `C = B[0][q-1] ^ ... ^ B[p-1][q-1]` and `Tag = TS(0x54, LE32(T) || C, T)`.

Lanes may be computed in parallel. Within a slice, a segment reads other lanes only outside that
slice, so the result does not depend on scheduling. The lib-Q implementation fills lanes
sequentially.

### Record header

Each stored record carries a header so that a later cost raise re-derives on the next unlock.
Integers are little-endian, and the length is exactly `11 + salt_len` bytes:

| Offset | Size | Field                       |
|--------|------|-----------------------------|
| 0      | 1    | algorithm id, `0x01`        |
| 1      | 4    | `m` (KiB)                   |
| 5      | 4    | `t`                         |
| 9      | 1    | `p`                         |
| 10     | 1    | `salt_len`, 16..=64         |
| 11     | n    | salt                        |

The context label is not stored: it is fixed by the code path that derives. The secret is not
stored either. Decoding fails closed with a typed error on any of these:

- an unknown algorithm id (`UnknownAlgorithm`);
- a truncated header, trailing bytes, or a length that disagrees with `salt_len`
  (`MalformedHeader`);
- a salt outside 16..=64 bytes (`InvalidSalt`);
- costs outside the structural range (`CostOutOfRange`);
- costs below the record floor, `m >= 16 MiB` and `t >= 2` (`CostBelowFloor`);
- costs above the ceiling the unlocking device passes (`CostAboveCeiling`).

The ceiling stops a tampered header from exhausting the device. `Header::new` refuses parameters
below the floor, so a record that would later fail to decode is never written.

Re-derivation only ratchets memory and passes upward. `needs_rehash(target)` is true only when the
target differs from the stored parameters and is at least as strong in both memory and passes.
Lanes are outside the ratchet: they split the same memory for parallel filling and do not change
what a guess costs, so a target that differs only in `p`, in either direction, re-derives the
record under the target's lane count. Allocation failure is
the typed error `AllocationFailed`. Nothing retries with, or falls back to, weaker parameters.

### Device-class presets

| Class   | `m`      | `t` | `p` | Ceiling (`m`, `t`, `p`) | Measured here, x86_64 (see below) |
|---------|----------|-----|-----|-------------------------|-----------------------------------|
| Phone   | 64 MiB   | 2   | 1   | 256 MiB, 8, 4           | 0.56 s                            |
| Desktop | 128 MiB  | 2   | 1   | 512 MiB, 8, 4           | 1.17 s                            |
| Server  | 32 MiB   | 3   | 1   | 128 MiB, 12, 4          | 0.41 s                            |

`p = 1` because the implementation fills lanes sequentially. More lanes would cost the defender the
same time and would let an attacker parallelise. The phone preset keeps ADR-era sizing: 64 MiB was
the proposed Argon2id memory for a phone. `t` drops from 3 to 2 because TSMH-1's compression is
slower than Argon2's (next paragraph). A server or relay node serves several unlocks concurrently, so its preset
trades memory for passes. Presets are data (`DeviceClass::params`). Changing one rewrites no record,
because each record keeps its own header and is raised on its next unlock.

Cost of `G`: TurboSHAKE256 absorbs the 1024-byte block in 8 permutation calls and squeezes 1024
bytes in 7 more, so one `G` is 15 calls of `Keccak-p[1600, 12]`. Argon2's `G` is 16 BLAKE2b-round
applications over 128-byte rows. Per block, TSMH-1 is therefore several times slower than Argon2id,
and at a fixed latency budget it fills less memory. The presets above are sized against measured
time, not copied from Argon2id recommendations.

Measured on 2026-11-28 with `cargo bench -p lib-q-pwhash --bench calibration` (release, criterion,
10 samples, medians). The host was one x86_64 virtual machine reporting "AMD EPYC" with two vCPUs.
The medians were: Server 406 ms, Phone 562 ms, Desktop 1.166 s. A first Desktop preset of 256 MiB
measured 2.290 s and was halved. Cost is linear in `m * t`, at about 4.3 ms per MiB per pass on that
host, which is 15 `Keccak-p[1600, 12]` calls per block.

Not measured: any phone (aarch64 Android), any server or relay hardware, or wasm. ESTIMATE: an aarch64
phone core runs this two to three times slower than the host above, so the Phone preset would take
1.1 to 1.7 s. That is inside an interactive unlock budget but should be confirmed with the bench on
a real device before the preset is frozen. The implementation is unoptimised: TurboSHAKE goes
through the `digest` API with a byte round trip per block, and no SIMD batching is used. A faster
`G` would raise the memory affordable at the same latency, and is welcome as a pure performance
change that keeps the KATs unchanged.

### Security notes

- Memory hardness comes from the layout (Argon2id's), not from the primitive. TSMH-1 inherits
  Argon2id's time-memory trade-off analysis to the extent that `G` behaves as a random function on
  1 KiB inputs. TurboSHAKE256 is modelled as a random oracle, which is at least as strong an
  assumption as the one Argon2's analysis makes of its BLAKE2b-based `G`. No new trade-off analysis
  was done for this ADR. The claim that the graph is Argon2id's is tested, not only argued:
  `lib-q-pwhash/reference/argon2id_layout_check.py` swaps Argon2id's primitives into the unchanged
  reference fill loop and reproduces the RFC 9106 section 5.3 Argon2id tag.
- Three differences from Argon2id were noted in review. None changes the pebbling bounds.
  - The first output word of `G`, which selects the next data-dependent reference block, is known
    once the 1 KiB input is absorbed: 8 of the 15 `Keccak-p[1600, 12]` calls. An attacker can
    fetch the next reference block while the squeeze finishes. That hides memory latency; it does
    not reduce the memory needed.
  - There is no multiplication hardening. Argon2's `G` uses 64-bit multiplies (BlaMka) to make the
    compute part of an ASIC costlier. Keccak is cheap in hardware, so the compute share of an
    attacker's area-time cost is lower than Argon2id's. Memory remains the dominant term.
  - The defender is about four times slower per block than an optimised Argon2 (4.3 ms per MiB
    per pass, measured below), so at a fixed latency it fills less memory. The Phone and Desktop
    presets, 64 MiB and 128 MiB at `t = 2`, stay above the usual Argon2id floor of 19 MiB at
    `t = 2`.
- Side channels are as in Argon2id. The first half of pass 0 is data-independent; after that the
  access pattern depends on the password. A cache-timing observer of the fill learns what it would
  learn from Argon2id.
- Domain separation: every TurboSHAKE call has a role byte. Every variable-length input to `H0` is
  length-prefixed. A required context label separates consumers, so two consumers given the same
  password and salt derive unrelated keys.
- Quantum: the KDF is symmetric. A Grover search over passwords pays one full TSMH-1 evaluation
  per oracle call. The KDF does not lift a low-entropy password above its own entropy, and PIN-based
  consumers still need online rate limiting or a device-bound secret `K`.
- Working memory, `H0`, the address blocks and the final block are zeroized after use. So are the
  TurboSHAKE hashers and readers: `lib-q-pwhash` requires `lib-q-sha3`'s `zeroize` feature, under
  which the sponge state and its input and output buffers are wiped on drop. Those hold password
  bytes, `H0` (which with the header is enough to recompute the key) and the key itself.
  `src/fill.rs` carries a compile-time assertion, so a build without the feature does not compile.

## Verification

- `lib-q-pwhash/tests/kat.rs`: seven known-answer vectors covering the minimum memory, the RFC
  9106 section 5.3 input shape, two data-dependent passes, memory rounding, a long password with a
  64-byte tag, an empty password with three lanes, and two address blocks per segment. They were
  produced by `lib-q-pwhash/reference/tsmh1_ref.py`, an independent pure-Python implementation
  written from this specification. Its own TurboSHAKE256 is checked against four vectors before
  it prints anything: the RFC 9861 empty-message vector, the RFC 9861 10032-byte output tail (74
  squeeze blocks), and two multi-block-absorb vectors under domain byte `0x07` taken from the
  vendored `lib-q-sha3/tests/data/turboshake/turboshake256_7.blb`. Changing any one byte of a KAT
  fails the test. The reference and the Rust were written by the same author in the same change,
  so their agreement shows the two match each other and the specification as that author read it.
- `lib-q-pwhash/reference/argon2id_layout_check.py`: the layout check described under Security
  notes. It is independent of the Rust and of TurboSHAKE, and its expected value is the RFC's.
- `lib-q-pwhash/tests/typed_errors.rs`: every typed error, the header round trip, the floor and
  ceiling, the rehash ratchet and its lane rule, and the binding of every input into the output.
- `lib-q-pwhash/benches/calibration.rs`: one derivation per device-class preset, run on the target.

The KATs are an internal cross-check between two implementations, not conformance evidence. TSMH-1
is defined here and has no external vectors.

## Consequences

- Consumers of the earlier Argon2id design switch to `lib_q_pwhash` with their own context label.
  The products are pre-release, so this is a hard cutover with no Argon2id reader and no
  compatibility shim. Each consumer repository is changed under its own work item.
- lib-Q gains no BLAKE2b dependency. The password KDF uses only `lib-q-sha3`.
- Retuning a preset is a data change. Records written under the old preset are raised on next
  unlock.
