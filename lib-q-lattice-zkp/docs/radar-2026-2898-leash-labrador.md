# Radar triage: ePrint 2026/2898 — LEASH: When LaBRADOR's Guarantees Go Astray

Triage record from the IACR ePrint feed. Paper: *LEASH: When LaBRADOR's Guarantees Go Astray*,
Xiang Wang and Ji Xiang, IACR ePrint 2026/2898 (<https://eprint.iacr.org/2026/2898>).

Date: 2026-12-01. Tree: `main` at `17dbfde0`. This is a **triage note**, not a security claim.
Nothing here has been reviewed by a cryptographer. No crate code changed.

Register: **VERIFIED** = run or read here, command given. **INFERRED** = reasoning from verified
facts. **NOT CHECKED** = could not be examined; say so rather than guess.

## 1. Result

1. **No libQ code is affected.** No crate implements LaBRADOR, a LaBRADOR-style recursion, a
   Johnson-Lindenstrauss projection or a response decomposition. Section 3 has the inventory.
2. **The BLNS / LaZer profile is LNP22, not LaBRADOR.** Not affected.
3. **One docs-only option is exposed:** the "LaBRADOR membership argument, ~7.56 KB" row of
   `lib-q-zkp/docs/anon-cred-wire-fork-recommendation.md`. libQ holds no code and no parameters for
   it, so there is nothing to repair or test here. Two things about its size figure are wrong or
   unsupported, independent of what LEASH says (section 4):
   - the implementation it was taken from changed its norm bounds, projection constants and
     challenge bound after the figure was written;
   - **the figure is, very probably, the size of one recursion round and not of a complete proof.**
     The same implementation's own estimate of a complete proof is 74 to 127 KiB on generic
     statements.
4. **The LEASH paper body was not read.** Only the abstract was reachable (section 2). The specific
   counterexample conditions and the repaired bounds are NOT CHECKED. Finding 1 and 2 do not depend
   on them. Finding 3 does: whether the upstream repairs of section 4.1 are the ones LEASH asks for
   is open.

## 2. What the paper claims (abstract only)

VERIFIED, read from the ePrint abstract page:

- counterexamples in which LaBRADOR's concrete parameter-selection strategy fails completeness,
  even for valid binary R1CS witnesses;
- inconsistencies in the recursive relation transformations;
- inaccurate probability bounds in the knowledge-extraction analysis;
- repairs, with an analysis of how norm bounds, decomposition parameters and challenge
  distributions change.

NOT CHECKED: the body. `curl https://eprint.iacr.org/2026/2898.pdf` returned HTTP 403 (a browser
challenge page) and the mirror `eprint.iacr.asia` returned HTTP 521 from the environment used. The
original LaBRADOR paper (ePrint 2022/1341) was unreachable the same way, so no statement below
quotes either paper.

## 3. Inventory

Scope: every path in `lib-q-zkp` and `lib-q-lattice-zkp`, docs included, plus the top-level notes
they cite.

VERIFIED by `git grep -il labrador origin/main` (4 files, all Markdown, no source file) and by
`rg -il 'johnson.lindenstrauss|R1CS|labrador' lib-q-lattice-zkp/src lib-q-zkp/src` (no file).
The words "recursive" and "decompose" do occur in source: STARK-in-STARK aggregation and bit-range
AIRs in `lib-q-zkp` (row 1) and the hash gadget of row 4. Neither is a lattice argument.

| # | Path | What it is | LaBRADOR or recursion? | Where its parameters come from | Verdict |
|---|---|---|---|---|---|
| 1 | `lib-q-zkp/src/**` (STARK, AIR, membership, Merkle, wire, `aggregation.rs`) | FRI/STARK over BabyBear and Mersenne31. `aggregation.rs` recurses a STARK verifier inside a STARK (feature `recursive-proofs-experimental`) | no LaBRADOR. The recursion is hash-based | own FRI configuration | **not affected**: hash-based, no lattice argument, no norm bound |
| 2 | `lib-q-zkp/src/stark_baby_bear.rs`, test helper `lnp22_abdlop_presentation_size_model` | analytic size model for an LNP22 presentation | no | one calibration point, the 29 093 B LaZer measurement | **not affected**: models LNP22; has no LaBRADOR row |
| 3 | `lib-q-lattice-zkp/src/sigma/{opening,linear,amortise,uniqueness,hierarchical,norm}.rs`, `blind.rs`, `token.rs` | Schnorr-style opening and linear proofs with rejection sampling; `amortise` is one batch challenge over many openings | no. Proofs are linear-size and nothing is recursed on | frozen `LatticeZkpProfileV0` (`profile.rs`): the ML-DSA ring, own mask and response bounds | **not affected**: no projection, no decomposition, no recursion |
| 4 | `lib-q-lattice-zkp/src/sigma/accumulator.rs` | SIS Merkle accumulator, cleartext relation only. The zero-knowledge layer is not implemented | no. `decompose` is the base-2 gadget of the hash, not a proof-system decomposition | draft functional parameters, marked param-pending in the module | **not affected**: nothing is proven |
| 5 | `lib-q-lattice-zkp/src/lazer/**` (feature `lazer-compat`) and its KATs | byte-exact port of the public-parameter layer of LaZer's BLNS anonymous-credential demo | no. The demo is LNP22 (see below) | LaZer commit `10eafeca`, `python/anon_cred` | **not affected**: LNP22, and this slice proves nothing |
| 6 | `docs/lazer-blns-parameter-note.md`, `docs/lazer-blns-l1/*`, `lib-q-zkp/docs/blns-138bit-parameter-set.md`, `lib-q-zkp/docs/estimator/*` | lattice-estimator runs on the MLWE and MSIS instances of the LNP22 header | no | LaZer's generated `anon_cred_params.h` | **not affected**: both notes state the LaBRADOR backend was not run |
| 7 | `lib-q-zkp/docs/anon-cred-wire-fork-recommendation.md` sections 1, 3 and 6; repeated in `radar-2025-2099-dv-zksnark.md` sections 2 and 4 | docs-only option: a LaBRADOR membership argument for the accumulator, priced at "~7.56 KB" | **yes** | chosen at prove time by the C library `lazer-crypto/labrador` (`lab_params_gen`, `pack_params_gen`); libQ picks none. Commit not recorded in the doc | **exposed, not testable in libQ.** Size figure corrected in that doc; see section 4 |
| 8 | `radar-2025-1220-rok-and-roll.md` | names LaBRADOR as design lineage | mention only | none | **not affected** |

Row 5, VERIFIED against LaZer at `10eafeca4cd53ff4fc54193dce904dbd0026fefd`:
`python/anon_cred/anon_cred.py` builds `lin_prover_state_t` and `lin_verifier_state_t` (lines 46,
47, 123, 169), and `anon_cred_params.h` starts with "auto-generated by lnp-tbox.sage". LaZer pins a
LaBRADOR submodule at that commit (`src/labrador` at `8b6626b2`), but
`git grep -il labrador 10eafeca -- src/lin-proofs.c src/lnp-tbox.c src/lnp-quad.c src/abdlop.c python/anon_cred`
returns nothing: the credential path does not touch it.

Row 7, VERIFIED against LaZer at `b958e24` (its head on 2026-12-01):
`python/succinct_zkp/membership_proof.py` imports `labrados` and proves with `PS.pack_prove()`.
The fork recommendation cites `test_proofsystem_setup.c:77`, `MIN(1<<(i+1), 32)`; that file and
that line exist in `lazer-crypto/labrador` and not in `lattice-dogs/labrador`. So the option is
built on `lazer-crypto/labrador`, a re-implementation of LaBRADOR (the code of ePrint 2026/1289),
not on the original implementation.

Acceptance asked, for each affected entry, for a test that fails on the unrepaired parameters and
passes on the repaired ones. **No such test exists and none was written:** rows 1 to 6 and 8 hold
no LaBRADOR parameters, and row 7 has no libQ code. The upstream prover needs AVX-512, which the
environment used does not have, so the failure was not reproduced upstream either.

## 4. The "~7.56 KB" figure

### 4.1 The implementation changed after the figure was written

VERIFIED, `git log` of `lazer-crypto/labrador` and of `lazer-crypto/lazer`:

- The fork recommendation was written on 2026-08-11. LaZer's head on that date was `2fa3dfb`
  (2026-06-17), pinning `lazer-crypto/labrador` at `3f95485`, that repository's initial commit and
  the only one that existed. INFERRED: the figure was measured on `3f95485`.
- Between 2026-09-09 and 2026-10-09 upstream changed how parameters are chosen. LaZer moved to
  `c1ae0e6` on 2026-10-09.

| upstream commit | change |
|---|---|
| `85c0bec` adjust operator norm | challenge operator-norm bound `T`, ring degree 256: `10 // FIXME` to `9.5` |
| `bafeb14` use dimension-adaptive tail factors for norm bounds | fixed factors `1.3`, `1.4`, `1.1` on the squared norm bounds replaced by `tail_factor(dim)` and `tail_factor_u(dim)`, which target a completeness error of 2^-40 |
| `df30228` update JL constants | infinity-norm projection: slack denominator `0.74` to `0.49`, modulus divisor `91` to `61` |
| `5fc08b5` increase outer commitments size | outer commitment: `SIS1_NCOEF` `32` to `64`, and its term in the proof size |
| `897e2cf` fix dachshund: ~1KB of proof size unaccounted for certain instances | size accounting |

Norm bounds and the challenge distribution are two of the three kinds of parameter the LEASH
abstract names. INFERRED from `bafeb14` alone: on short vectors the old fixed factors are below the
bound upstream now uses. `tail_factor(dim) > 1.3` for `dim < 1581`, `tail_factor_u(dim) > 1.3` for
`dim < 1387`, and `tail_factor_u(dim) > 1.1` for `dim < 12477` (computed from the two formulas in
`proofsystem.c`). So on small witnesses the unrepaired parameters are not covered by the argument
that gives the repaired ones a 2^-40 completeness error. That is the failure class of LEASH's first
claim. NOT CHECKED: whether it is the same failure, how often the unrepaired parameters actually
reject an honest proof, and whether upstream's repairs are sufficient by LEASH's analysis. The
upstream commits do not cite the paper.

### 4.2 The figure is very probably one round, not a proof

VERIFIED, `lib-q-zkp/docs/labrador-size-check/size-check.sh`, output in `results.txt` next to it.
The script builds upstream's parameter generator at `3f95485` and at `c1ae0e6` and prints its size
estimates. It proves nothing and executes no AVX-512 instruction.

Upstream has two estimates. `lab_params_gen` returns the message of **one** reduction round and the
size of the output witness that round leaves behind. `pack_params_gen` returns the **complete**
proof: every round plus the final witness (`pack.c`: the sum of `pisize[i]` plus the last
`wtsize`).

One round, statement of `r` vectors of `len` ring elements of degree 256 with squared norm bound
`len * 256` (what a binary witness needs), both commits. Upstream prints bits / 8192 and labels it
KB; it is written KiB here:

| r | len | input witness | one-round message | output witness left over |
|---:|---:|---:|---:|---:|
| 1 | 16 | 0.50 KiB | 7.47 KiB | 6.39 KiB |
| 2 | 1 000 | 62.50 KiB | **7.56 KiB** | 111.25 KiB |
| 1 | 2 500 | 78.12 KiB | **7.56 KiB** | 125.64 KiB |
| 2 | 2 500 | 156.25 KiB | 7.59 KiB | 199.59 KiB |
| 2 | 10 000 | 625.00 KiB | **10.00 KiB** | 524.10 KiB (old), 510.98 KiB (new) |
| 2 | 640 000 | 40 000 KiB | 10.09 KiB | 23 925.84 KiB |

The fork recommendation says "~7.56 KB for a height-64 Merkle path (16 simultaneous paths:
10.00 KB)" and "a 64x witness increase cost ~33% proof size". The one-round estimate produces
exactly 7.56 and exactly 10.00, sits at 7.47 to 7.59 below about 160 KiB of witness and at 9.97 to
10.09 above about 310 KiB, and 10.00 / 7.56 = 1.32. A round message that small leaves 111 to 524
KiB of witness still to be recursed on or sent.

INFERRED, strongly: the recommendation's two numbers are one-round message sizes. They are not the
size of a membership proof. The doc does not record the command that produced them and the working
tree is gone, so this cannot be settled by re-running the original measurement.

Complete proof, same kind of statement, 48 rows (`r` in 1, 2, 8; `len` from 16 to 1 000 000; with
and without zero knowledge):

| | `3f95485` (unrepaired) | `c1ae0e6` (repaired) |
|---|---:|---:|
| smallest | 75 409 B | 75 783 B |
| largest | 114 174 B | 130 418 B |
| change per row | | -10.7 % to +14.2 % |

With zero knowledge the repaired parameters are larger on every row, by 3.9 % to 14.2 %.

So, for the fork recommendation:

- upstream's repairs do not move the one-round number at all (7.56 and 10.00 at both commits);
- a complete proof is about ten times the quoted figure: roughly 74 to 127 KiB, not 7.56 KiB;
- the repairs move a complete proof by -10.7 % to +14.2 %.

Limits, read before quoting any of this:

- These are **upstream's estimates on generic statements**, not a measured proof of libQ's
  statement. The real number needs `python/succinct_zkp/benchmark_membership_proof.py` at LaZer
  `b958e24` on AVX-512 hardware or under emulation. NOT CHECKED here.
- The build is not upstream's (`-O1`, no `-ffast-math`, per-file target flags; see the script).
  The only cross-check available is that it prints the fork recommendation's 7.56 and 10.00.
- The original LaBRADOR paper's own proof sizes were not re-read (section 2).

## 5. What follows

- The fork recommendation now carries a caveat on the LaBRADOR row and on "two orders of
  magnitude". Its direction (lattice smaller than FRI) is not re-decided here: with a membership
  proof near 0.1 MiB the gap to the FRI arm's 0.9 to 1.2 MB is about one order of magnitude, not
  two. SUSPECTED, pending the measurement below.
- Still needed, in this order:
  1. Read the LEASH body and compare its repaired norm bounds, decomposition parameters and
     challenge distribution with `tail_factor`, the JL constants and `T` at `c1ae0e6`.
  2. Measure a complete height-64 membership proof at LaZer `b958e24`, and record the commit and
     the command next to the number.
  3. If a LaBRADOR-class argument is ever implemented in this crate, take parameters from a
     generator that states its completeness error, and add the fail-then-pass test this triage could
     not write.
