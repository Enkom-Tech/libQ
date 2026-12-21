#!/usr/bin/env bash
# Regenerate tests/vectors/lazer_coder_v0.txt from LaZer's OWN C code.
#
#   LAZER=<LaZer checkout at 10eafeca4cd53ff4fc54193dce904dbd0026fefd>
#   GMP_INC/GMP_LIB, MPFR_INC/MPFR_LIB: GMP 6.3 and MPFR 4.2 headers and libraries
#   ./gen_coder_kat.sh > ../vectors/lazer_coder_v0.txt
#
# Links LaZer's unmodified src/lazer.c (unity build) with hexl_stub.c: the coder never multiplies,
# so a vector produced here cannot have gone through the stubs (they abort if reached). The input
# script comes from coder_kat_input.py, which takes the masked message t from
# ../vectors/lazer_grandom_v0.txt (itself printed by LaZer). Builds TARGET_AMD64 and
# TARGET_GENERIC and refuses to emit anything unless the two outputs are byte-identical.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${LAZER:?}" "${GMP_INC:?}" "${GMP_LIB:?}" "${MPFR_INC:?}" "${MPFR_LIB:?}"
[ "$(git -C "$LAZER" rev-parse HEAD)" = 10eafeca4cd53ff4fc54193dce904dbd0026fefd ] || { echo "LaZer is not at 10eafeca" >&2; exit 1; }
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
F="$LAZER/third_party/Falcon-impl-20211101"
if [ ! -d "$F" ]; then
  (cd "$LAZER/third_party" && python3 -I -c "import zipfile;zipfile.ZipFile('Falcon-impl-20211101.zip').extractall('.')")
  patch -s -d "$F" -p1 < "$LAZER/src/falcon.patch"
fi
for t in AMD64 GENERIC; do
  mkdir -p "$work/$t"
  sed "s/#define TARGET TARGET_AMD64/#define TARGET TARGET_$t/" "$LAZER/config.h" > "$work/$t/config.h"
  (cd "$LAZER" && cp config.h "$work/config.orig" && cp "$work/$t/config.h" config.h \
     && rm -f lazer.h && make -s lazer.h && mv lazer.h "$work/$t/lazer.h"; cp "$work/config.orig" config.h)
  gcc -O1 -w -maes -mavx2 -mfma -mpclmul -mssse3 -I"$work/$t" -I"$LAZER" -I"$LAZER/src" -I"$F" \
      -I"$GMP_INC" -I"$MPFR_INC" -o "$work/ck_$t" "$here/coder_kat.c" "$LAZER/src/lazer.c" \
      "$here/hexl_stub.c" $(ls "$F"/*.c | grep -v -E 'test_falcon|speed') \
      -L"$MPFR_LIB" -lmpfr -L"$GMP_LIB" -lgmp -lm
done
python3 -I "$here/coder_kat_input.py" "$here/../vectors/lazer_grandom_v0.txt" > "$work/in.txt"
"$work/ck_AMD64" < "$work/in.txt" > "$work/a.txt"
"$work/ck_GENERIC" < "$work/in.txt" > "$work/g.txt"
cmp "$work/a.txt" "$work/g.txt" >&2
cat <<'HDR'
# LaZer proof/wire coder (src/coder.c) -- EXTERNAL ORACLE, third-party.
#
# origin: third-party (LaZer, https://github.com/lazer-crypto/lazer, commit
#         10eafeca4cd53ff4fc54193dce904dbd0026fefd -- NOT this repository's code).
# NOT self-generated: every "enc", "r*" and "dend" line below was printed by LaZer's own
# src/lazer.c (coder_enc_bytes / coder_enc_urandom2 / coder_enc_grandom2 / coder_enc_end and the
# matching decoders) via tests/lazer-ref/coder_kat.c, built for TARGET_AMD64 and TARGET_GENERIC
# with identical output. The input lines (case/bytes/u/g, dcase/dbytes/du/dg) come from
# tests/lazer-ref/coder_kat_input.py. Regenerate with tests/lazer-ref/gen_coder_kat.sh.
#
# Lines:
#   case <name>              an encoding; its ops follow, in order
#   bytes <hex>              coder.enc_bytes
#   u <bnd> c0 .. c63        coder.enc_urandom(bnd, poly), coefficients in [0, bnd)
#   g <log2o> c0 .. c63      coder.enc_grandom on one poly with that log2o
#   enc <hex>                coder.enc_end() output
#   rb <rc> <hex> | ru <rc> c0 .. c63 | rg <rc> c0 .. c63
#                            LaZer decoding "enc" back, one line per op (rc 0 = ok)
#   dend <ok> <nbytes>       coder_dec_end: 1 = padding valid; bytes consumed
#   dcase <name> <hex>       decode <hex> with the d* ops that follow
#   dbytes <n> | du <bnd> | dg <log2o>
#   dend skipped             an earlier op failed (python/lazer.py raises DecodingError there)
HDR
cat "$work/a.txt"
