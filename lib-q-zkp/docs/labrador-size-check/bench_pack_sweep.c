// Sweep of labrados pack_params_gen (parameter generation only, no proving).
// Same body as upstream bench_pack_params.c::test_pack_params_gen, with r/len/zk from argv
// and a one-line output. Built identically against two labrados commits.
#include <stdio.h>
#include <stdlib.h>
#include "proofsystem.h"
#include "pack.h"

int main(int argc, char **argv){
  size_t i, iwtbits, pibits = 0;
  statement st;
  pack_params pp;
  if(argc < 4) return 2;
  size_t r = strtoull(argv[1], 0, 10), len = strtoull(argv[2], 0, 10);
  int zk = atoi(argv[3]);
  int verbose = argc > 4;

  statement_init(st, r, r);
  st->zqcnst->nsigmam1 = (r > 1) ? 1 : 0;
  for(i=0;i<r;i++){
    st->n[i] = len;
    st->normsq[i] = len * N;
  }
  iwtbits = st->r * len * N;
  pack_params_gen(pp, &pibits, st, zk, iwtbits);
  if(verbose) pack_params_print(pp);
  printf("r=%zu len=%zu N=%d zk=%d witness_KB=%.2f proof_bytes=%.0f proof_KB=%.2f\n",
         r, len, N, zk, ((double) iwtbits)/8192, ((double) pibits)/8, ((double) pibits)/8192);
  st->zqcnst->nsigmam1 = 0;
  pack_params_free(pp);
  statement_free(st);
  return 0;
}
