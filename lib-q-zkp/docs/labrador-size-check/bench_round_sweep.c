// One LaBRADOR round: upstream bench_labrador_params.c::test_ldr_params_gen with r/len/split
// from argv and a one-line output. "proof" here is ONE round's message; the output witness still
// has to be recursed on or sent.
#include <stdio.h>
#include <stdlib.h>
#include "proofsystem.h"
#include "labrador_core.h"

int main(int argc, char **argv){
  size_t i, iwtbits, pibits = 0, owtbits = 0;
  statement st;
  lab_params pp;
  if(argc < 4) return 2;
  size_t r = strtoull(argv[1], 0, 10), len = strtoull(argv[2], 0, 10);
  int split = atoi(argv[3]);

  statement_init(st, r, r);
  for(i=0;i<r;i++){
    st->n[i] = len;
    st->normsq[i] = len * N;
  }
  iwtbits = st->r * len * N;
  if(lab_params_gen(pp, &pibits, &owtbits, st, 0, 0, 0, split, 1, JL_L2_SLACK)){
    printf("r=%zu len=%zu split=%d witness_KB=%.2f NOPARAMS\n", r, len, split, ((double) iwtbits)/8192);
  } else {
    printf("r=%zu len=%zu split=%d witness_KB=%.2f round_proof_KB=%.2f out_witness_KB=%.2f\n",
           r, len, split, ((double) iwtbits)/8192, ((double) pibits)/8192, ((double) owtbits)/8192);
    lab_params_free(pp);
  }
  statement_free(st);
  return 0;
}
