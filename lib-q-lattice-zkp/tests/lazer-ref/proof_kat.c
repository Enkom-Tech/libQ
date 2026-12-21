/*
 * Print the p1 proof box of LaZer's anon_cred demo, for tests/vectors/lazer_p1_proof_v0.txt.
 *
 * Built by gen_p1_proof_kat.sh against LaZer at 10eafeca. The inputs are fixed: the public
 * seeds are SHAKE128(0x00/0x01), the message is byte i = 7*i+1, the mask seed is 0x5a..0x5a and
 * the prover coins are 0x11..0x11. The statement is A = [AR, AM], u = -t, w = [r, m], exactly
 * `user_t.maskmsg` before it appends the proof to `tenc`.
 */
#include "lazer.h"
#include "anon_cred_params.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void unhex(uint8_t *o, const char *h, size_t n)
{
  for (size_t i = 0; i < n; i++)
    sscanf(h + 2 * i, "%2hhx", &o[i]);
}

int main(void)
{
  uint8_t blindsig_seed[32], p1_seed[32];
  unhex(blindsig_seed,
        "0b784469a0628e03861cd8a196dfafa0e9e8056d04cddcc49f0746b9ad43ccb2", 32);
  unhex(p1_seed,
        "44b9b48dabe99470cabbdcd4a155cf1bcd86452388b0a6d5b67e86833677c082", 32);

  lazer_init();
  polyring_srcptr ring = p1_param->tbox_params->tbox->ring;
  int_srcptr q = polyring_get_mod(ring);

  polymat_t AR, AM;
  polymat_alloc(AR, ring, 8, 16);
  polymat_alloc(AM, ring, 8, 8);
  polymat_urandom(AR, q, 14, blindsig_seed, 1);
  polymat_urandom(AM, q, 14, blindsig_seed, 2);

  uint8_t msg[64];
  for (int i = 0; i < 64; i++)
    msg[i] = (uint8_t)(7 * i + 1);
  polyvec_t m;
  polyvec_alloc(m, ring, 8);
  for (unsigned i = 0; i < 8; i++)
    {
      int64_t c[64];
      for (int k = 0; k < 64; k++)
        c[k] = (msg[8 * i + k / 8] >> (7 - k % 8)) & 1;
      poly_set_coeffvec_i64(polyvec_get_elem(m, i), c);
    }

  uint8_t rseed[32];
  memset(rseed, 0x5a, 32);
  polyvec_t r;
  polyvec_alloc(r, ring, 16);
  INT_T(l2, 2);
  INT_T(bnd, 1);
  int_set_i64(bnd, 109 * 109);
  uint32_t dom = 0;
  for (;;)
    {
      polyvec_grandom(r, 1, rseed, dom);
      polyvec_l2sqr(l2, r);
      if (int_le(l2, bnd))
        break;
      dom++;
      if (dom > 1000)
        {
          fprintf(stderr, "dom fail\n");
          return 1;
        }
    }

  polyvec_t t;
  polyvec_alloc(t, ring, 8);
  polyvec_mul(t, AR, r);
  polyvec_addmul(t, AM, m, 0);
  polyvec_mod(t, t);

  polymat_t A1;
  polymat_alloc(A1, ring, 8, 24);
  polymat_set_zero(A1);
  polymat_set_submat(A1, AR, 0, 0, 8, 16, 1, 1);
  polymat_set_submat(A1, AM, 0, 16, 8, 8, 1, 1);
  polyvec_t u1, w1;
  polyvec_alloc(u1, ring, 8);
  polyvec_alloc(w1, ring, 24);
  polyvec_set(u1, t);
  polyvec_neg_self(u1);
  for (unsigned i = 0; i < 16; i++)
    poly_set(polyvec_get_elem(w1, i), polyvec_get_elem(r, i));
  for (unsigned i = 0; i < 8; i++)
    poly_set(polyvec_get_elem(w1, 16 + i), polyvec_get_elem(m, i));

  lin_prover_state_t ps;
  lin_prover_init(ps, p1_seed, p1_param);
  lin_prover_set_statement(ps, A1, u1);
  lin_prover_set_witness(ps, w1);

  unsigned long plen = lin_params_get_prooflen(p1_param);
  uint8_t *proof = malloc(plen);
  size_t len = plen;
  uint8_t coins[32];
  memset(coins, 0x11, 32);
  lin_prover_prove(ps, proof, &len, coins);

  printf("params p1\ndom %u\nlen %zu\nproof ", dom, len);
  for (size_t i = 0; i < len; i++)
    printf("%02x", proof[i]);
  printf("\n");
  return 0;
}
