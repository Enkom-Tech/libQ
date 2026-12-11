#!/usr/bin/env bash
# Print LaBRADOR size estimates from the parameter generator of lazer-crypto/labrador ("labrados"),
# for two checkouts of it, without proving anything and without AVX-512 hardware.
#
#   git clone https://github.com/lazer-crypto/labrador labrados
#   git -C labrados worktree add --detach ../lab-old 3f95485139ffaa65fe572da809b90772901372e5
#   git -C labrados worktree add --detach ../lab-new c1ae0e612d5accd9e7d9d1c264951c1afe949c83
#   bash size-check.sh lab-old lab-new > results.txt
#
# Why this builds differently from upstream's Makefile: upstream compiles everything with
# -march=native and needs AVX-512. Parameter generation is scalar arithmetic, so each translation
# unit is compiled without AVX-512 code generation when it compiles that way, and with
# -march=icelake-server only when it calls AVX-512 intrinsics. Those units are linked but never
# executed here. -O1 instead of upstream's -O3 -ffast-math; the numbers are not bit-for-bit
# upstream's build, see the note that cites this script.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[[ $# -eq 2 ]] || { echo "usage: size-check.sh <old-checkout> <new-checkout>" >&2; exit 2; }

common=(labrador_core.c labrador.c timing.c proofsystem.c constraints.c comkey.c data.c polx.c
        poly.c polz.c aesctr.c randombytes.c fips202.c ntt.c jlproj.c gaussian.c)
pack_extra=(pack.c labradoodle.c labrador_tail.c rejection.c lnp.c)

build() { # <checkout>
  local dir=$1 f o
  local -a common_objs=() pack_objs=()
  cp "$here/bench_round_sweep.c" "$here/bench_pack_sweep.c" "$dir/"
  (
    cd "$dir"
    for f in bench_round_sweep.c bench_pack_sweep.c "${common[@]}" "${pack_extra[@]}"; do
      o=sizecheck_${f%.c}.o
      gcc -std=gnu2x -w -O1 -fwrapv -march=x86-64-v3 -DNDEBUG -c "$f" -o "$o" 2>/dev/null ||
        gcc -std=gnu2x -w -O1 -fwrapv -march=icelake-server -DNDEBUG -c "$f" -o "$o"
    done
    for f in "${common[@]}"; do common_objs+=("sizecheck_${f%.c}.o"); done
    for f in "${pack_extra[@]}"; do pack_objs+=("sizecheck_${f%.c}.o"); done
    gcc sizecheck_bench_round_sweep.o "${common_objs[@]}" -o bench_round_sweep -lm
    gcc sizecheck_bench_pack_sweep.o "${common_objs[@]}" "${pack_objs[@]}" -o bench_pack_sweep -lm
  )
}

field() { tr ' ' '\n' | sed -n "s/^$1=\([0-9.]*\)$/\1/p"; }

for dir in "$1" "$2"; do
  build "$dir"
  echo "# $(basename "$dir"): $(git -C "$dir" rev-parse HEAD) $(git -C "$dir" log -1 --format=%cs)"
done

echo
echo "## one round (lab_params_gen): message size, and the output witness still to be handled"
echo "r len witness_KB | old round_proof_KB out_witness_KB | new round_proof_KB out_witness_KB"
for rl in "1 16" "1 64" "1 256" "2 156" "2 1000" "1 2500" "2 2500" "1 10000" "2 10000" "2 40000" "2 160000" "2 640000"; do
  read -r r len <<<"$rl"
  o=$("$1/bench_round_sweep" "$r" "$len" 1); n=$("$2/bench_round_sweep" "$r" "$len" 1)
  echo "$rl $(field witness_KB <<<"$o") | $(field round_proof_KB <<<"$o") $(field out_witness_KB <<<"$o") | $(field round_proof_KB <<<"$n") $(field out_witness_KB <<<"$n")"
done

echo
echo "## complete proof (pack_params_gen): all rounds plus the final witness, bytes"
echo "zk r len witness_KB | old_bytes new_bytes change"
for zk in 0 1; do for r in 1 2 8; do for len in 16 64 256 1024 4096 16384 65536 1000000; do
  o=$("$1/bench_pack_sweep" "$r" "$len" "$zk"); n=$("$2/bench_pack_sweep" "$r" "$len" "$zk")
  ob=$(field proof_bytes <<<"$o"); nb=$(field proof_bytes <<<"$n")
  echo "$zk $r $len $(field witness_KB <<<"$o") | $ob $nb $(awk -v a="$ob" -v b="$nb" 'BEGIN{printf "%+.1f%%", 100*(b-a)/a}')"
done; done; done
