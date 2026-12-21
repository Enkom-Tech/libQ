/* Reference harness: run LaZer's own coder (src/coder.c, unmodified, linked
 * from src/lazer.c) over a script read from stdin, and print what it encodes
 * and decodes. The calls are the per-polynomial ones python/lazer.py's coder_t
 * reaches (coder_enc_urandom2 / coder_enc_grandom2 / coder_enc_bytes and their
 * decoders; the polyvec_t variants loop over these).
 *
 * Script (one token stream, whitespace-separated):
 *   case <name>                        start an encoding
 *     bytes <hex>                      coder_enc_bytes
 *     u <bnd> c0 .. c63                coder_enc_urandom2, mbits = bnd.bit_length()
 *     g <log2o> c0 .. c63              coder_enc_grandom2
 *   end                                coder_enc_end, then decode the result with
 *                                      the same op shapes and print every value
 *   dcase <name> <hex>                 start decoding <hex> (no encoding)
 *     dbytes <n> | du <bnd> | dg <log2o>
 *   dend                               coder_dec_end
 * Every input line is echoed, so the output file carries its own inputs. */
#include "lazer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXOPS 64
#define MAXBUF 32768

typedef struct { char kind; long arg; int64_t c[64]; uint8_t b[256]; unsigned nb; } op_t;

static unsigned bitlen(long v) { unsigned n = 0; while (v) { n++; v >>= 1; } return n; }
static unsigned unhex(uint8_t *o, const char *h)
{ unsigned n = strlen(h) / 2; for (unsigned i = 0; i < n; i++) sscanf(h + 2*i, "%2hhx", &o[i]); return n; }
static void phex(const uint8_t *b, unsigned n) { for (unsigned i = 0; i < n; i++) printf("%02x", b[i]); }

static polyring_ptr RING;

static int dec_op(coder_state_t st, char kind, long arg, int64_t *c, uint8_t *b, unsigned nb)
{
  POLY_T(p, RING);
  int rc = 0;
  if (kind == 'b') rc = coder_dec_bytes(st, b, nb);
  else if (kind == 'u') {
    INT_T(m, 1); int_set_i64(m, arg);
    rc = coder_dec_urandom2(st, p, m, bitlen(arg));
    poly_get_coeffvec_i64(c, p);
  } else { coder_dec_grandom2(st, p, (unsigned)arg); poly_get_coeffvec_i64(c, p); }
  return rc;
}

static void print_dec(char kind, int rc, const int64_t *c, const uint8_t *b, unsigned nb)
{
  if (kind == 'b') { printf("rb %d", rc); if (rc == 0) { printf(" "); phex(b, nb); } printf("\n"); return; }
  printf("r%c %d", kind, rc);
  if (rc == 0) for (int k = 0; k < 64; k++) printf(" %lld", (long long)c[k]);
  printf("\n");
}

int main(void)
{
  static uint8_t buf[MAXBUF], hexbuf[2*MAXBUF + 1];
  static char tok[2*MAXBUF + 1], name[128];
  static op_t ops[MAXOPS];
  unsigned nops = 0;
  lazer_init();
  INT_T(q, 1); int_set_i64(q, 12289);
  POLYRING_T(ring, q, 64);
  RING = ring;
  coder_state_t st;
  int decoding = 0, failed = 0;

  while (scanf("%s", tok) == 1) {
    if (!strcmp(tok, "case")) { scanf("%127s", name); printf("case %s\n", name); nops = 0; }
    else if (!strcmp(tok, "bytes") || !strcmp(tok, "u") || !strcmp(tok, "g")) {
      op_t *o = &ops[nops++];
      o->kind = tok[0];
      if (o->kind == 'b') { scanf("%s", (char *)hexbuf); o->nb = unhex(o->b, (char *)hexbuf);
        printf("bytes %s\n", (char *)hexbuf); continue; }
      scanf("%ld", &o->arg); printf("%c %ld", o->kind, o->arg);
      for (int k = 0; k < 64; k++) { long long v; scanf("%lld", &v); o->c[k] = v; printf(" %lld", v); }
      printf("\n");
    }
    else if (!strcmp(tok, "end")) {
      memset(buf, 0xa5, sizeof buf);   /* not zero: the coder must clear what it uses */
      coder_enc_begin(st, buf);
      for (unsigned i = 0; i < nops; i++) {
        op_t *o = &ops[i];
        POLY_T(p, RING);
        if (o->kind == 'b') coder_enc_bytes(st, o->b, o->nb);
        else {
          poly_set_coeffvec_i64(p, o->c);
          if (o->kind == 'u') { INT_T(m, 1); int_set_i64(m, o->arg); coder_enc_urandom2(st, p, m, bitlen(o->arg)); }
          else coder_enc_grandom2(st, p, (unsigned)o->arg);
        }
      }
      coder_enc_end(st);
      unsigned nbits = coder_get_offset(st);
      if (nbits % 8) { fprintf(stderr, "offset %u not byte aligned\n", nbits); return 1; }
      printf("enc "); phex(buf, nbits / 8); printf("\n");
      coder_dec_begin(st, buf);
      for (unsigned i = 0; i < nops; i++) {
        int64_t c[64]; uint8_t b[256];
        int rc = dec_op(st, ops[i].kind, ops[i].arg, c, b, ops[i].nb);
        print_dec(ops[i].kind, rc, c, b, ops[i].nb);
        if (rc) { fprintf(stderr, "round trip failed in %s\n", name); return 1; }
      }
      int ok = coder_dec_end(st);
      printf("dend %d %u\n", ok, coder_get_offset(st) / 8);
    }
    else if (!strcmp(tok, "dcase")) {
      scanf("%127s %s", name, (char *)hexbuf);
      printf("dcase %s %s\n", name, (char *)hexbuf);
      memset(buf, 0, sizeof buf);
      unhex(buf, (char *)hexbuf);
      coder_dec_begin(st, buf);
      decoding = 1; failed = 0;
    }
    else if (decoding && (!strcmp(tok, "dbytes") || !strcmp(tok, "du") || !strcmp(tok, "dg"))) {
      long arg; scanf("%ld", &arg);
      printf("%s %ld\n", tok, arg);
      if (failed) continue;
      int64_t c[64]; uint8_t b[256];
      char kind = tok[1];
      int rc = dec_op(st, kind, arg, c, b, (unsigned)arg);
      print_dec(kind, rc, c, b, (unsigned)arg);
      if (rc) failed = 1;   /* python/lazer.py raises DecodingError here */
    }
    else if (!strcmp(tok, "dend")) {
      if (failed) printf("dend skipped\n");
      else { int ok = coder_dec_end(st); printf("dend %d %u\n", ok, coder_get_offset(st) / 8); }
      decoding = 0;
    }
    else { fprintf(stderr, "bad token %s\n", tok); return 1; }
  }
  return 0;
}
