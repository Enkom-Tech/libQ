# E3/D5 phone measurement: S1 and S2 on a Pixel 7 Pro (libQ commit e916c9e7)

MEASURED on a physical phone; closes the "phone run pending" item of
`../credential-narrow-trace-s2.md`. Not a soundness or privacy claim.

## Setup

- Device: Google Pixel 7 Pro (cheetah), SoC GS201, arm64-v8a, Android 17, governor `sched_pixel`,
  idle, USB powered (not mains-charger), screen state not controlled. Single thread (no `parallel` features).
- Thermal: battery temperature (`dumpsys battery`) 34.9 C before the depth-20 run, 35.2 after it, 35.3 after
  depth 8, 35.7 after depth 32. No throttling was observed or checked directly; the per-iteration spread
  (e.g. S1 depth 20: 2.83-4.58 s across the 11 iterations) shows run-to-run noise on this device.
- Build: commit `e916c9e7c035c220dc0e3e607c21fb2216e3ed73`, rustc 1.100.1, release profile (workspace
  profile, no `target-cpu=native`), target `aarch64-linux-android`, Android NDK 27.2.12479018, API 29 linker,
  built on Windows (`rustup target add aarch64-linux-android` under the pinned 1.100.1 toolchain).
- Settings: `--class phone --iters 11`, both workloads, median of 11.

## Commands

```sh
export ANDROID_NDK_HOME=<sdk>/ndk/27.2.12479018
export ADB=<sdk>/platform-tools/adb.exe        # optional; default `adb`
for D in 20 8 32; do
  scripts/phone-bench-android.sh -o lib-q-zkp/docs/phone/s2-phone-pixel7pro-d$D.json \
    -l "Pixel 7 Pro, Android 17, governor sched_pixel, cool, USB powered, idle" \
    -- --iters 11 --depth $D --workload stark.credential_s2_zk --workload stark.membership_s1_zk
done
python3 scripts/phone-bench-compare.py lib-q-zkp/docs/phone/s2-phone-pixel7pro-d8.json   # likewise d20, d32
```

Raw JSON: `s2-phone-pixel7pro-d{8,20,32}.json`. Compare output: `compare-output.txt`.

## Results (median of 11)

| workload | depth | prove ms | verify ms | proof bytes | peak RSS MiB |
|---|---|---|---|---|---|
| `stark.credential_s2_zk` | 8  | 3058.7 | 19.5 | 699 291 | 77.7 |
| `stark.membership_s1_zk` | 8  | 1767.3 | 19.0 | 691 271 | 74.9 |
| `stark.credential_s2_zk` | 20 | 4150.5 | 21.2 | 760 522 | 136.8 |
| `stark.membership_s1_zk` | 20 | 3431.7 | 20.5 | 752 310 | 132.0 |
| `stark.credential_s2_zk` | 32 | 7055.5 | 24.1 | 824 766 | 254.5 |
| `stark.membership_s1_zk` | 32 | 6481.1 | 23.1 | 816 510 | 245.8 |

S3 verdict (bounds as in `scripts/phone-bench-compare.py`: prove <= 3 s, verify <= 50 ms,
RSS <= 256 MiB, proof <= 200 KiB): **FAIL** for both workloads at all three depths. Size fails everywhere
(3.4x to 4.0x the bound). Prove time fails for S2 at every depth and for S1 at depths 20 and 32; S1 depth 8
passes on time (but fails on size). Verify and RSS are within bounds (S2 depth 32 RSS is 1.5 MiB under).
Depth-8 S2 at 3.06 s is within 2% of the bound, so the time verdict at depth 8 is noise-limited.
L5 (lattice) remains INCONCLUSIVE: no real lattice workload exists.

Phone vs the 2-vCPU EPYC VM numbers in `../credential-narrow-trace-s2.md`: proof bytes are identical;
prove time is 4.6% to 8.8% slower than the VM at depth 20 and 32 (VM S2: 3958 / 6746 ms).
