#!/usr/bin/env bash
# Regenerate tests/vectors/lazer_grandom_v0.txt from LaZer's OWN C code.
#
#   LAZER=<LaZer checkout at 10eafeca4cd53ff4fc54193dce904dbd0026fefd>
#   GMP_INC/GMP_LIB, MPFR_INC/MPFR_LIB: GMP 6.3 and MPFR 4.2 headers and libraries
#   HEXL must be built inside the checkout first, the way LaZer's Makefile builds it:
#     cd $LAZER/third_party && unzip hexl-development.zip && cd hexl-development
#     cmake -S . -B build -DHEXL_BENCHMARK=OFF -DHEXL_TESTING=OFF -DCMAKE_BUILD_TYPE=Release \
#           -DCMAKE_POLICY_VERSION_MINIMUM=3.5      # needed with CMake >= 4 (cpu_features)
#     cmake --build build
#   ./gen_grandom_kat.sh > ../vectors/lazer_grandom_v0.txt
#
# Links LaZer's unmodified src/lazer.c (unity build) with its src/hexl.cpp and Intel HEXL, so the
# product t = AR*r + AM*m is LaZer's own CRT/NTT multiply. Builds TARGET_AMD64 (AES-NI) and
# TARGET_GENERIC and refuses to emit anything unless every output of the two agrees.
# Every harness run is its own process: LaZer's Gaussian sign-bit buffer is function-static.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${LAZER:?}" "${GMP_INC:?}" "${GMP_LIB:?}" "${MPFR_INC:?}" "${MPFR_LIB:?}"
[ "$(git -C "$LAZER" rev-parse HEAD)" = 10eafeca4cd53ff4fc54193dce904dbd0026fefd ] || { echo "LaZer is not at 10eafeca" >&2; exit 1; }
H="$LAZER/third_party/hexl-development"
hexl_lib=$(ls "$H"/build/hexl/lib*/libhexl.a 2>/dev/null | head -n 1)
[ -n "$hexl_lib" ] || { echo "build HEXL first (see the header of this script)" >&2; exit 1; }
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
  g++ -O2 -w -I"$work/$t" -I"$LAZER/src" -I"$H/hexl/include" -c -o "$work/$t/hexl.o" "$LAZER/src/hexl.cpp"
  gcc -O1 -w -maes -mavx2 -mfma -mpclmul -mssse3 -I"$work/$t" -I"$LAZER" -I"$LAZER/src" -I"$F" \
      -I"$GMP_INC" -I"$MPFR_INC" -o "$work/gk_$t" "$here/grandom_kat.c" "$LAZER/src/lazer.c" \
      "$work/$t/hexl.o" $(ls "$F"/*.c | grep -v -E 'test_falcon|speed') "$hexl_lib" \
      -L"$MPFR_LIB" -lmpfr -L"$GMP_LIB" -lgmp -lm -lstdc++
done
# Inputs. Each maskmsg row: seed, message, l2 bound. 11881 = 109^2 is anon_cred.py's bound; the
# two smaller bounds make LaZer's resample loop run (once ending exactly AT the bound, once 6x).
rep() { python3 -I -c "print('$1' * 32)"; }
wseed=$(rep 5a)
msg1=$(python3 -I -c "print(bytes(range(64)).hex())")
msg2=$(python3 -I -c "import hashlib;print(hashlib.shake_128(b'lazer grandom kat message').digest(64).hex())")
rows="$(rep 5a) $msg1 11881
$(rep a7) $msg1 9700
$(rep 3c) $msg2 9300"
for t in AMD64 GENERIC; do
  {
    echo "widths $wseed"; "$work/gk_$t" widths "$wseed"
    while read -r s m b; do echo "maskmsg $s $m $b"; "$work/gk_$t" maskmsg "$s" "$m" "$b"; done <<< "$rows"
  } > "$work/$t.txt"
done
cmp "$work/AMD64.txt" "$work/GENERIC.txt" >&2
python3 -I "$here/format_grandom_kat.py" "$work/AMD64.txt"
