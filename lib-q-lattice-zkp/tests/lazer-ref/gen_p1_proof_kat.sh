#!/usr/bin/env bash
# Regenerate tests/vectors/lazer_p1_proof_v0.txt from LaZer's OWN C code.
#
#   LAZER=<LaZer checkout at 10eafeca4cd53ff4fc54193dce904dbd0026fefd>
#   GMP_INC/GMP_LIB, MPFR_INC/MPFR_LIB: GMP 6.3 and MPFR 4.2 headers and libraries
#   ./gen_p1_proof_kat.sh > ../vectors/lazer_p1_proof_v0.txt
#
# Links LaZer's unmodified static library (src/lazer.c, src/hexl.cpp and Falcon) and calls the
# real prover `lin_prover_prove`. Builds TARGET_AMD64 and TARGET_GENERIC and refuses to emit
# anything unless the two outputs are byte-identical.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${LAZER:?}" "${GMP_INC:?}" "${GMP_LIB:?}" "${MPFR_INC:?}" "${MPFR_LIB:?}"
[ "$(git -C "$LAZER" rev-parse HEAD)" = 10eafeca4cd53ff4fc54193dce904dbd0026fefd ] || { echo "LaZer is not at 10eafeca" >&2; exit 1; }
work=$(mktemp -d)
trap 'cp "$work/config.orig" "$LAZER/config.h"' EXIT
cp "$LAZER/config.h" "$work/config.orig"
for t in AMD64 GENERIC; do
  sed "s/#define TARGET TARGET_AMD64/#define TARGET TARGET_$t/" "$work/config.orig" > "$LAZER/config.h"
  rm -f "$LAZER/lazer.h" "$LAZER/liblazer.a" "$LAZER/src/lazer_static.o"
  (cd "$LAZER" && make -s lib-static \
      CPPFLAGS="-DNDEBUG -I$GMP_INC -I$MPFR_INC" \
      libmpfr="-L$MPFR_LIB -lmpfr" libgmp="-L$GMP_LIB -lgmp")
  gcc -O1 -w -I"$LAZER" -I"$LAZER/src" -I"$LAZER/python/anon_cred" \
      -I"$LAZER/third_party/Falcon-impl-20211101" \
      -I"$GMP_INC" -I"$MPFR_INC" -o "$work/pk_$t" "$here/proof_kat.c" \
      "$LAZER/liblazer.a" "$LAZER/third_party/hexl-development/build/hexl/lib64/libhexl.a" \
      -L"$MPFR_LIB" -lmpfr -L"$GMP_LIB" -lgmp -lm -lstdc++
  "$work/pk_$t" > "$work/$t.txt"
done
cp "$work/config.orig" "$LAZER/config.h"
cmp "$work/AMD64.txt" "$work/GENERIC.txt" >&2
cat <<'HDR'
# LaZer anon_cred p1 proof box -- EXTERNAL ORACLE, third-party origin.
#
# origin: third-party (LaZer, https://github.com/lazer-crypto/lazer, commit
#         10eafeca4cd53ff4fc54193dce904dbd0026fefd -- NOT this repository's code).
# NOT self-generated: printed by LaZer's own src/lazer.c (lin_prover_prove ->
# lnp_tbox_encproof) via tests/lazer-ref/proof_kat.c, built for TARGET_AMD64 and
# TARGET_GENERIC with byte-identical output. Regenerate with
# tests/lazer-ref/gen_p1_proof_kat.sh.
#
# Statement: A = [AR, AM] (8x24), u = -t, w = [r, m], with the same AR, AM, m and
# r as the p1 path of python/anon_cred/anon_cred.py:
#   BLINDSIGPP = SHAKE128(0x00).digest(32)
#   AR = urandom(8x16, dom 1), AM = urandom(8x8, dom 2)
#   m = 64 bytes 0x01,0x08,0x0f,...,0xfe (byte i = 7*i+1)
#   r = polyvec_grandom(16, log2o=1, seed=0x5a..0x5a, dom until l2(r) <= 109^2)
#   prover coins = 0x11..0x11
# p1_param: q=2199023255717, D=7, omega=8, log2stdev=(17,12,13,20).
#
# Lines:
#   params p1
#   dom <n>                 the grandom domain r used
#   len <n>                 proof length in bytes
#   proof <hex>             lnp_tbox_encproof output
HDR
cat "$work/AMD64.txt"
