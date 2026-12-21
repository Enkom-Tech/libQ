/* Reference harness: dump LaZer's discrete-Gaussian sampling and the anon_cred
 * masked-message commitment, using LaZer's own src/lazer.c (unmodified) linked with
 * Intel HEXL. Two modes, each meant to run in a FRESH process because LaZer's
 * gaussian155 keeps its sign-bit buffer in function-static storage:
 *
 *   grandom_kat widths  <seedhex>            intvec_grandom over a fixed list of
 *                                            (log2o, nelems, dom), in this order, in one
 *                                            process (so the static buffer carries over)
 *   grandom_kat maskmsg <seedhex> <msghex> <l2bound>
 *                                            anon_cred.py user_t.maskmsg up to t:
 *                                            r = polyvec_t.grandom_static(RING,16,1,seed,0,0,l2bound)
 *                                            m = polyvec_t(RING,8,msg), t = AR*r + AM*m
 */
#include "lazer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void unhex(uint8_t *o, const char *h, size_t n)
{ for (size_t i = 0; i < n; i++) sscanf(h + 2*i, "%2hhx", &o[i]); }

/* The (log2o, nelems, dom) list. Each row is printed with its parameters, and
 * tests/lazer_grandom_kat.rs reads them back from the vector file. */
static const unsigned CASES[][3] = {
  { 0, 64, 0 }, { 1, 64, 1 }, { 1, 37, 2 }, { 2, 64, 3 }, { 5, 64, 4 }, { 7, 13, 5 },
  { 12, 64, 6 }, { 13, 64, 7 }, { 17, 64, 8 }, { 18, 64, 9 }, { 20, 64, 10 }, { 23, 64, 11 },
  { 23, 200, 12 }, { 1, 64, 0xffffffffu },
};

static int widths(const uint8_t seed[32])
{
  for (size_t c = 0; c < sizeof CASES / sizeof CASES[0]; c++) {
    unsigned log2o = CASES[c][0], n = CASES[c][1], dom = CASES[c][2];
    intvec_t v; intvec_alloc(v, n, 1);
    intvec_grandom(v, log2o, seed, dom);
    printf("g %u %u %u", log2o, n, dom);
    for (unsigned i = 0; i < n; i++) printf(" %lld", (long long)intvec_get_elem_i64(v, i));
    printf("\n");
    intvec_free(v);
  }
  return 0;
}

static int64_t l2sqr(polyvec_t r)
{
  int64_t s = 0; int64_t c[64];
  for (unsigned i = 0; i < polyvec_get_nelems(r); i++) {
    poly_get_coeffvec_i64(c, polyvec_get_elem(r, i));
    for (int k = 0; k < 64; k++) s += c[k] * c[k];
  }
  return s;
}

static void dump_vec(const char *name, polyvec_t v, int mod)
{
  int64_t c[64];
  for (unsigned i = 0; i < polyvec_get_nelems(v); i++) {
    poly_get_coeffvec_i64(c, polyvec_get_elem(v, i));
    printf("%s %u", name, i);
    for (int k = 0; k < 64; k++) printf(" %lld", (long long)(mod ? ((c[k] % 12289) + 12289) % 12289 : c[k]));
    printf("\n");
  }
}

static int maskmsg(const uint8_t seed[32], const uint8_t msg[64], int64_t l2bound)
{
  uint8_t ppseed[32];
  shake128_state_t sh; shake128_init(sh); { uint8_t z = 0; shake128_absorb(sh, &z, 1); }
  shake128_squeeze(sh, ppseed, 32); shake128_clear(sh);
  /* The ring exactly as python/lazer.py polyring_t(64, 12289) builds it: one CRT modulus
   * (moduli_d64[0] > (q-1)^2 * 64 * 128), log2q = 14, log2d = 6, Pmodq = 0, inv2 = 6145. */
  INT_T(q, 1); int_set_i64(q, 12289);
  INT_T(pmodq, 1); int_set_i64(pmodq, 0);
  INT_T(inv2, 1); int_set_i64(inv2, 6145);
  polyring_t ring = { { q, 64, 14, 6, moduli_d64, 1, pmodq, NULL, inv2 } };
  polymat_t AR, AM; polymat_alloc(AR, ring, 8, 16); polymat_alloc(AM, ring, 8, 8);
  polymat_urandom(AR, q, 14, ppseed, 1); polymat_urandom(AM, q, 14, ppseed, 2);

  /* polyvec_t.grandom(log2o=1, seed, dom=0, seed_inc=0, l2bound); anon_cred.py uses
   * l2bound = wl2[0]^2 = 109^2. A smaller bound is accepted so a vector can exercise the
   * resample loop, which the real bound almost never enters. */
  polyvec_t r; polyvec_alloc(r, ring, 16);
  uint32_t dom = 0;
  polyvec_grandom(r, 1, seed, dom);
  while (l2sqr(r) > l2bound) { dom++; polyvec_grandom(r, 1, seed, dom); }
  printf("rdom %u\nrl2sqr %lld\n", dom, (long long)l2sqr(r));
  dump_vec("r", r, 0);

  /* polyvec_t(RING, 8, msg): 8 bytes per polynomial, poly_t(ring, bytes) puts
   * int.from_bytes(bytes, "big") bit (63 - k) into coefficient k */
  polyvec_t m; polyvec_alloc(m, ring, 8);
  for (unsigned i = 0; i < 8; i++) {
    int64_t c[64];
    for (int k = 0; k < 64; k++) c[k] = (msg[8*i + k/8] >> (7 - k%8)) & 1;
    poly_set_coeffvec_i64(polyvec_get_elem(m, i), c);
  }
  dump_vec("m", m, 0);

  polyvec_t t; polyvec_alloc(t, ring, 8);
  polyvec_mul(t, AR, r);
  polyvec_addmul(t, AM, m, 0);
  polyvec_mod(t, t);
  dump_vec("t", t, 1);
  return 0;
}

int main(int argc, char **argv)
{
  uint8_t seed[32], msg[64];
  if (argc < 3) return 2;
  unhex(seed, argv[2], 32);
  lazer_init();
  if (!strcmp(argv[1], "widths")) return widths(seed);
  if (!strcmp(argv[1], "maskmsg") && argc == 5) {
    unhex(msg, argv[3], 64); return maskmsg(seed, msg, strtoll(argv[4], NULL, 10));
  }
  return 2;
}
